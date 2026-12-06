package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

const requestSignInMutation = `mutation($input: SignInRequestInput!) {
	requestSignIn(input: $input) {
		__typename
		... on SignInSent { user displayName email expiresAt }
		... on InviteRejected { reason }
	}
}`

const completeSignInMutation = `mutation($input: SignInInput!) {
	completeSignIn(input: $input) {
		__typename
		... on InviteEnrolled { device { user deviceNumber certificate serial } pairing { inviter pairingToken { token } } }
		... on InviteRejected { reason }
	}
}`

// verifierAndChallenge is a phone's secret and the SHA-256 of it it sends with requestSignIn.
func verifierAndChallenge() (string, string) {
	raw := make([]byte, 32)
	rand.Read(raw)
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

type signInSent struct {
	Typename    string `json:"__typename"`
	Reason      string
	User        string
	DisplayName string
	Email       string
}

func (e *testEnv) requestSignIn(t *testing.T, code, passcode, challenge string) signInSent {
	t.Helper()
	answer := e.anonymous(t, requestSignInMutation, map[string]any{"input": map[string]any{
		"code": code, "passcode": passcode, "challenge": challenge}}, "requestSignIn")
	var got signInSent
	json.Unmarshal([]byte(answer), &got)
	return got
}

func (e *testEnv) completeSignIn(t *testing.T, token, verifier string, key *ecdsa.PrivateKey) invitedResult {
	t.Helper()
	answer := e.anonymous(t, completeSignInMutation, map[string]any{"input": map[string]any{
		"token": token, "verifier": verifier, "deviceName": "Pixel 10", "csr": csrOf(t, key), "keyProtection": "TEE"}},
		"completeSignIn")
	var got invitedResult
	json.Unmarshal([]byte(answer), &got)
	return got
}

var signInLink = regexp.MustCompile(`ptt://signin\?t=([A-Za-z0-9_-]+)`)

// Dana, who joined by hen's invite, reinstalls Talk. Hen sends an ordinary invite to her email: its preview says she
// is on Talk already, her phone asks for a sign-in link, the server mails it to her email (and nowhere else), and
// only the phone that asked can open it: then it is her device 2, and she pairs with hen again by the invite's token.
func TestSigningBackInByAFriendsInvite(t *testing.T) {
	env := newTestEnv(t)
	env.addUser(t, "hen")
	hen := env.phone(t, "hen")
	mailbox := &fakeMail{}
	env.server.mail = mailbox
	code, passcode, _ := env.createInviteWithPasscode(t, hen, "dana@example.com")
	first, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if got := env.enrollWithInvite(t, redeem{code: code, passcode: passcode, email: "dana@example.com"}, first); got.Typename != "InviteEnrolled" {
		t.Fatalf("dana joins: %+v", got)
	}
	// An invite to an address with no user can't sign anyone in.
	fresh, freshPasscode, _ := env.createInviteWithPasscode(t, hen, "eve@example.com")
	_, challenge := verifierAndChallenge()
	if got := env.requestSignIn(t, fresh, freshPasscode, challenge); got.Reason != "NO_ACCOUNT" {
		t.Fatalf("a sign-in for an address with no user: %+v", got)
	}

	code, passcode, _ = env.createInviteWithPasscode(t, hen, "Dana@Example.com")
	list := env.graphql(t, hen.client, `{ invites { email onTalk } }`, nil)
	if !strings.Contains(string(list.Data["invites"]), `{"email":"dana@example.com","onTalk":true}`) ||
		!strings.Contains(string(list.Data["invites"]), `{"email":"eve@example.com","onTalk":false}`) {
		t.Fatalf("hen's invites: %s", list.Data["invites"])
	}
	preview := env.anonymous(t, `query($c: String!) { invitePreview(code: $c) { ... on InvitePreview { account } } }`,
		map[string]any{"c": code}, "invitePreview")
	if preview != `{"account":"Dana Cohen"}` {
		t.Fatalf("preview = %s", preview)
	}
	// An app from before signing in by invite still hears EMAIL_TAKEN.
	second, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if got := env.enrollWithInvite(t, redeem{code: code, passcode: passcode, email: "dana@example.com"}, second); got.Reason != "EMAIL_TAKEN" {
		t.Fatalf("enrollWithInvite to a taken email: %+v", got)
	}

	verifier, challenge := verifierAndChallenge()
	if got := env.requestSignIn(t, code, otherDigits(passcode), challenge); got.Reason != "WRONG_PASSCODE" {
		t.Fatalf("a wrong passcode: %+v", got)
	}
	if got := env.requestSignIn(t, code, passcode, "short"); got.Reason != "INVALID_CODE" {
		t.Fatalf("a malformed challenge: %+v", got)
	}
	before := len(mailbox.sent)
	sent := env.requestSignIn(t, code, passcode, challenge)
	if sent.Typename != "SignInSent" || sent.User != "dana" || sent.DisplayName != "Dana Cohen" || sent.Email != "da••@example.com" {
		t.Fatalf("requestSignIn = %+v", sent)
	}
	if len(mailbox.sent) != before+1 || mailbox.sent[before].to != "dana@example.com" {
		t.Fatalf("mailed %+v", mailbox.sent[before:])
	}
	mailed := mailbox.sent[before].body
	if !strings.Contains(mailed, webPages+"signin#t=") {
		t.Fatalf("the mail has no web link:\n%s", mailed)
	}
	oldToken := signInLink.FindStringSubmatch(mailed)[1]

	// "Send again": a new link, and the first stops working.
	sent = env.requestSignIn(t, code, passcode, challenge)
	token := signInLink.FindStringSubmatch(mailbox.sent[len(mailbox.sent)-1].body)[1]
	if sent.Typename != "SignInSent" || token == oldToken {
		t.Fatalf("again: %+v", sent)
	}
	if got := env.completeSignIn(t, oldToken, verifier, second); got.Reason != "INVALID_CODE" {
		t.Fatalf("the replaced link: %+v", got)
	}
	// Opened on another phone (it doesn't have the verifier): refused, and the link still works on the right one.
	otherVerifier, _ := verifierAndChallenge()
	if got := env.completeSignIn(t, token, otherVerifier, second); got.Reason != "OTHER_PHONE" {
		t.Fatalf("another phone: %+v", got)
	}
	got := env.completeSignIn(t, token, verifier, second)
	if got.Typename != "InviteEnrolled" || got.Device.User != "dana" || got.Device.DeviceNumber != 2 ||
		got.Pairing.Inviter != "hen" || got.Pairing.PairingToken == nil {
		t.Fatalf("completeSignIn = %+v", got)
	}
	if again := env.completeSignIn(t, token, verifier, second); again.Reason != "INVALID_CODE" {
		t.Fatalf("the link a second time: %+v", again)
	}
	if again := env.requestSignIn(t, code, passcode, challenge); again.Reason != "INVALID_CODE" {
		t.Fatalf("the used invite: %+v", again)
	}
}

// Without mail, a sign-in link can't be sent: NO_MAIL, and the invite still works later.
func TestSigningInWithoutMail(t *testing.T) {
	env := newTestEnv(t)
	env.addUser(t, "hen")
	hen := env.phone(t, "hen")
	code, passcode, _ := env.createInviteWithPasscode(t, hen, "dana@example.com")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	env.enrollWithInvite(t, redeem{code: code, passcode: passcode, email: "dana@example.com"}, key)
	code, passcode, _ = env.createInviteWithPasscode(t, hen, "dana@example.com")
	_, challenge := verifierAndChallenge()
	if got := env.requestSignIn(t, code, passcode, challenge); got.Reason != "NO_MAIL" {
		t.Fatalf("without mail: %+v", got)
	}
}
