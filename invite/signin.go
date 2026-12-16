package invite

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"log"
	"strings"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
	"github.com/chencohensolutions/push-to-talk-server-go/enroll"
)

// Signing back in by a friend's invite (2026-12-06, hen): someone who already has a user here and reinstalls Talk, or
// has a new phone, gets an ordinary invite from a friend, to their own email. Opening it, their phone asks for a
// sign-in link (RequestSignIn); the server mails it to the account's email, never anywhere else, and the link works
// once, for an hour, and only on the phone that asked: that phone sends the SHA-256 of a secret it keeps (the
// challenge) when it asks, and the secret itself when it completes the sign-in (CompleteSignIn), as in OAuth's PKCE.
// So a link that reaches someone else, or is opened on another phone, signs nobody in.

// SignInTTL is how long a mailed sign-in link works.
const SignInTTL = time.Hour

// maxSignInMails is how many sign-in links one invite may have mailed: "Send again" a few times, not a mail bomb.
const maxSignInMails = 5

// Rejections of signing in that the phone shows its own words for.
const (
	// The server can't send mail (no gmail in config.json, or mail-login wasn't run).
	RejectNoMail Rejection = "NO_MAIL"
	// The sign-in link was opened on another phone than the one that asked for it.
	RejectOtherPhone Rejection = "OTHER_PHONE"
	// No user here has the invite's (or the given) email: join with enrollWithInvite instead.
	RejectNoAccount Rejection = "NO_ACCOUNT"
)

// SignInMail mails user the sign-in link (a ptt://signin link) until expiresAt.
type SignInMail func(user auth.User, link string, expiresAt time.Time) error

// signIn is one mailed sign-in link waiting to be opened; in memory, so a restart means "Send again".
type signIn struct {
	tokenHash string
	user      string
	invite    string
	challenge string
	expires   time.Time
}

// SignInSent is what RequestSignIn answers: where the link went (masked) and until when it works.
type SignInSent struct {
	User        string
	DisplayName string
	Email       string
	ExpiresAt   time.Time
}

// SignInRequest asks for a sign-in link by an invite.
type SignInRequest struct {
	Code     string
	Passcode string
	// For an invite without an email: the account's address. Ignored when the invite has one.
	Email string
	// base64url (no padding) of the SHA-256 of the secret the phone keeps.
	Challenge string
}

// Account is the user an invite's email belongs to, or nil: the invitePreview's "Welcome back" and the inviter's
// "already on Talk".
func (s *Service) Account(email string) *auth.User {
	if email == "" {
		return nil
	}
	return s.Users.FindByEmail(email)
}

// RequestSignIn checks the invite and its passcode, finds the user with its email and mails them a sign-in link bound
// to req.Challenge. Asking again replaces the earlier link of the same invite, which stops working.
func (s *Service) RequestSignIn(clientIP string, req SignInRequest) (SignInSent, Rejection, error) {
	invite, rejection := s.find(clientIP, req.Code)
	if rejection != "" {
		return SignInSent{}, rejection, nil
	}
	if challenge, err := base64.RawURLEncoding.DecodeString(req.Challenge); err != nil || len(challenge) != sha256.Size {
		return SignInSent{}, RejectInvalidCode, nil
	}
	if rejection := s.checkPasscode(clientIP, invite, req.Passcode); rejection != "" {
		return SignInSent{}, rejection, nil
	}
	email := invite.Email
	if email == "" {
		normalized, err := NormalizeEmail(req.Email)
		if err != nil {
			return SignInSent{}, RejectInvalidEmail, nil
		}
		email = normalized
	}
	user := s.Account(email)
	if user == nil {
		return SignInSent{}, RejectNoAccount, nil
	}
	if user.Name == invite.InvitedBy {
		return SignInSent{}, RejectOwnInvite, nil
	}
	if s.SignInMail == nil {
		return SignInSent{}, RejectNoMail, nil
	}
	s.mu.Lock()
	if s.mailed[invite.ID] >= maxSignInMails {
		s.mu.Unlock()
		return SignInSent{}, RejectRateLimited, nil
	}
	s.mailed[invite.ID]++
	s.mu.Unlock()

	raw := make([]byte, 32)
	rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires := s.now().Add(SignInTTL)
	if expires.After(invite.ExpiresAt) {
		expires = invite.ExpiresAt
	}
	pending := signIn{tokenHash: hashCode(token), user: user.Name, invite: invite.ID, challenge: req.Challenge, expires: expires}
	s.mu.Lock()
	now := s.now()
	for hash, p := range s.signIns {
		if p.invite == invite.ID || !now.Before(p.expires) {
			delete(s.signIns, hash)
		}
	}
	s.signIns[pending.tokenHash] = pending
	s.mu.Unlock()

	if err := s.SignInMail(*user, "ptt://signin?t="+token, expires); err != nil {
		s.mu.Lock()
		delete(s.signIns, pending.tokenHash)
		s.mu.Unlock()
		log.Printf("Invite %s: the sign-in link for %s couldn't be mailed: %v", invite.ID, user.Name, err)
		return SignInSent{}, RejectNoMail, nil
	}
	log.Printf("Invite %s from %s: a sign-in link mailed to %s (%s), until %s", invite.ID, invite.InvitedBy, user.Name,
		user.Email, expires.Format(time.TimeOnly))
	return SignInSent{User: user.Name, DisplayName: user.DisplayName, Email: MaskEmail(user.Email), ExpiresAt: expires}, "", nil
}

// SignInCompletion opens a mailed sign-in link on the phone that asked for it.
type SignInCompletion struct {
	Token string
	// The secret whose SHA-256 was the challenge.
	Verifier string
	enroll.Request
}

// CompleteSignIn checks the link's token and that this is the phone that asked for it (its verifier), uses the invite
// up and enrolls the device as the user, and gives a pairing token of the inviter, as Enroll does. The phone starts
// over then (replaceIdentityKey), which signs out the user's other devices.
func (s *Service) CompleteSignIn(clientIP string, req SignInCompletion) (enroll.Enrolled, Pairing, Rejection, error) {
	if !s.limiter.Allow(clientIP) {
		return enroll.Enrolled{}, Pairing{}, RejectRateLimited, nil
	}
	hash := hashCode(strings.TrimSpace(req.Token))
	s.mu.Lock()
	pending, ok := s.signIns[hash]
	s.mu.Unlock()
	if !ok || !s.now().Before(pending.expires) {
		s.limiter.Fail(clientIP)
		return enroll.Enrolled{}, Pairing{}, RejectInvalidCode, nil
	}
	sum := sha256.Sum256([]byte(req.Verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(pending.challenge)) != 1 {
		// Not burned: a link opened on the wrong phone by mistake still works on the right one.
		s.limiter.Fail(clientIP)
		return enroll.Enrolled{}, Pairing{}, RejectOtherPhone, nil
	}
	if !enroll.CheckRequest(req.Request) {
		return enroll.Enrolled{}, Pairing{}, RejectInvalidCSR, nil
	}
	if s.Users.Find(pending.user) == nil {
		return enroll.Enrolled{}, Pairing{}, RejectInvalidCode, nil
	}
	s.mu.Lock()
	_, still := s.signIns[hash]
	delete(s.signIns, hash)
	s.mu.Unlock()
	if !still {
		return enroll.Enrolled{}, Pairing{}, RejectInvalidCode, nil
	}
	invite, found := s.Store.byID(pending.invite)
	if ok, err := s.Store.Use(pending.invite, pending.user); err != nil || !ok || !found {
		if err != nil {
			return enroll.Enrolled{}, Pairing{}, "", err
		}
		return enroll.Enrolled{}, Pairing{}, RejectInvalidCode, nil
	}
	s.mu.Lock()
	delete(s.wrong, pending.invite)
	delete(s.mailed, pending.invite)
	s.mu.Unlock()
	enrolled, err := s.Enrollment.EnrollAs(pending.user, req.Request)
	if err != nil {
		return enroll.Enrolled{}, Pairing{}, "", err
	}
	log.Printf("Invite %s from %s used: %s signed back in by the mailed link", invite.ID, invite.InvitedBy, pending.user)
	pairing, err := s.pairing(invite.InvitedBy)
	if err != nil {
		log.Printf("Invite %s: no pairing token for %s: %v", invite.ID, invite.InvitedBy, err)
		pairing = Pairing{Inviter: invite.InvitedBy}
	}
	return enrolled, pairing, "", nil
}

// MaskEmail shows enough of an address to recognise it: "da••@gmail.com".
func MaskEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return email
	}
	local := []rune(email[:at])
	keep := 2
	if len(local) <= 2 {
		keep = 1
	}
	if len(local) <= keep {
		return email
	}
	return string(local[:keep]) + strings.Repeat("•", len(local)-keep) + email[at:]
}
