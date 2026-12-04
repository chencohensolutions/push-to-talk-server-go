package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"sync"
	"time"
)

// Crockford-style alphabet: 32 symbols without I, L, O and U, so 0/O and 1/I/L cannot be confused.
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const (
	codeLength = 8
	// CodeTTL is how long an enrollment code stays valid.
	CodeTTL = 10 * time.Minute
)

type pendingCode struct {
	User      string
	ExpiresAt time.Time
	// Made by a phone of User (createLinkCode), not by the admin.
	Link bool
	// Made by an admin's phone for User (createEnrollmentLink).
	ByAdmin bool
}

// CodeStore holds one-time enrollment codes in memory, keyed by the SHA-256 of the normalized code
// so the codes themselves are never kept. A server restart drops all pending codes.
type CodeStore struct {
	mu    sync.Mutex
	codes map[[32]byte]pendingCode
	now   func() time.Time
}

func NewCodeStore(now func() time.Time) *CodeStore {
	return &CodeStore{codes: map[[32]byte]pendingCode{}, now: now}
}

// Create returns a new code for user, formatted for display ("K7QM-4XPD").
func (s *CodeStore) Create(user string) (string, time.Time) {
	return s.add(pendingCode{User: user, ExpiresAt: s.now().Add(CodeTTL)})
}

// MaxLinkCodes is how many codes a user's own phones may have waiting at once (CreateLink).
const MaxLinkCodes = 3

// CreateLink returns a new code for user made by one of its own phones (createLinkCode), to enroll another phone of
// the same user. ok is false when the user already has MaxLinkCodes of them waiting.
func (s *CodeStore) CreateLink(user string) (code string, expiresAt time.Time, ok bool) {
	s.mu.Lock()
	s.removeExpired()
	waiting := 0
	for _, p := range s.codes {
		if p.User == user && p.Link {
			waiting++
		}
	}
	s.mu.Unlock()
	if waiting >= MaxLinkCodes {
		return "", time.Time{}, false
	}
	code, expiresAt = s.add(pendingCode{User: user, ExpiresAt: s.now().Add(CodeTTL), Link: true})
	return code, expiresAt, true
}

// MaxAdminCodes is how many codes an admin's phones may have waiting at once for one user (CreateByAdmin).
const MaxAdminCodes = 3

// CreateByAdmin returns a new code for user made by an admin's phone (createEnrollmentLink). ok is false when user
// already has MaxAdminCodes of them waiting.
func (s *CodeStore) CreateByAdmin(user string) (code string, expiresAt time.Time, ok bool) {
	s.mu.Lock()
	s.removeExpired()
	waiting := 0
	for _, p := range s.codes {
		if p.User == user && p.ByAdmin {
			waiting++
		}
	}
	s.mu.Unlock()
	if waiting >= MaxAdminCodes {
		return "", time.Time{}, false
	}
	code, expiresAt = s.add(pendingCode{User: user, ExpiresAt: s.now().Add(CodeTTL), ByAdmin: true})
	return code, expiresAt, true
}

func (s *CodeStore) add(pending pendingCode) (string, time.Time) {
	raw := make([]byte, codeLength)
	rand.Read(raw)
	for i := range raw {
		raw[i] = codeAlphabet[raw[i]&31] // 256 is a multiple of 32: no modulo bias
	}
	code := string(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpired()
	s.codes[sha256.Sum256([]byte(code))] = pending
	return code[:4] + "-" + code[4:], pending.ExpiresAt
}

// Peek reports the pending code without using it up.
func (s *CodeStore) Peek(code string) (pendingCode, bool) {
	key, ok := codeKey(code)
	if !ok {
		return pendingCode{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpired()
	pending, ok := s.codes[key]
	return pending, ok
}

// Redeem uses up the code. Lookup and removal happen under one lock, so a code works only once
// even when two requests race.
func (s *CodeStore) Redeem(code string) (pendingCode, bool) {
	key, ok := codeKey(code)
	if !ok {
		return pendingCode{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpired()
	pending, ok := s.codes[key]
	if ok {
		delete(s.codes, key)
	}
	return pending, ok
}

func (s *CodeStore) removeExpired() {
	now := s.now()
	for key, pending := range s.codes {
		if !now.Before(pending.ExpiresAt) {
			delete(s.codes, key)
		}
	}
}

// codeKey normalizes what the user typed (case, dashes, spaces, look-alike letters) and hashes it.
func codeKey(input string) ([32]byte, bool) {
	normalized := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ':
			return -1
		case 'O', 'o':
			return '0'
		case 'I', 'i', 'L', 'l':
			return '1'
		}
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, input)
	if len(normalized) != codeLength || strings.Trim(normalized, codeAlphabet) != "" {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(normalized)), true
}
