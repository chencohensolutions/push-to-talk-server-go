package resolver

import (
	"sync"
	"time"
)

// maxEmailLookups is how many userByEmail one user may ask a minute: enough to type an address, too few to go through
// a list of them looking for who is on the server.
const maxEmailLookups = 30

// lookupLimiter counts each user's userByEmail calls in the last minute (memory only).
type lookupLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

// allow records one lookup by user at now and reports whether it is within maxEmailLookups a minute.
func (l *lookupLimiter) allow(user string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	recent := l.seen[user][:0]
	for _, t := range l.seen[user] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxEmailLookups {
		l.seen[user] = recent
		return false
	}
	l.seen[user] = append(recent, now)
	return true
}
