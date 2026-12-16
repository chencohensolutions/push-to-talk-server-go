package discovery

import (
	"context"
	"crypto/ed25519"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// Publisher keeps this server's record in the DHT: at start, every RepublishEvery (nodes forget a record after
// about two hours), and within CheckEvery of its addresses changing. Without a Node (discovery off) it only keeps
// Current up to date, for serverInfo.discovery.
type Publisher struct {
	Node        *Node
	Key         ed25519.PrivateKey
	Fingerprint string
	PublicURL   string
	Port        string
	// Asked for the public IPv4 address; nil asks no one (tests).
	STUN []string
	// The router's outside addresses forwarded to this server ("https://ip:port": its own port, then outside 443),
	// none while the router forwards none; nil when the server doesn't map its port (portmap.Mapper).
	Mapped func() []string
	// Kept is where the server was last seen to be, before this run (addresses.json); nil when unknown.
	Kept []string
	// Changed is told the addresses each time they differ from Kept (which they then become), and whether the server
	// moved: see Moved.
	Changed func(addresses []string, moved bool)

	mu      sync.Mutex
	current []string // Addresses when last worked out
	last    Record
}

var (
	RepublishEvery = 45 * time.Minute
	CheckEvery     = 5 * time.Minute
)

// Addresses is where this server can be reached now (Own).
func (p *Publisher) Addresses(ctx context.Context) []string {
	ip, err := PublicIPv4(ctx, p.STUN)
	if err != nil {
		ip = nil
	}
	return Own(p.PublicURL, p.mapped(), p.Port, ip)
}

func (p *Publisher) mapped() []string {
	if p.Mapped == nil {
		return nil
	}
	return p.Mapped()
}

// Current is where this server can be reached, as last worked out (without asking STUN before the first time).
func (p *Publisher) Current() []string {
	p.mu.Lock()
	current := p.current
	p.mu.Unlock()
	if current == nil {
		return Own(p.PublicURL, p.mapped(), p.Port, nil)
	}
	return current
}

// Last is the record last published, with no addresses before the first.
func (p *Publisher) Last() Record {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// Run publishes until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	var publishedAt time.Time
	failures := 0
	for {
		ask, cancel := context.WithTimeout(ctx, 10*time.Second)
		addresses := p.Addresses(ask)
		cancel()
		p.mu.Lock()
		changed := !slices.Equal(addresses, p.last.Addresses)
		p.current = addresses
		p.mu.Unlock()
		if p.Changed != nil && !slices.Equal(addresses, p.Kept) {
			moved := Moved(p.Kept, addresses)
			p.Kept = addresses
			p.Changed(addresses, moved)
		}
		if p.Node != nil && (changed || time.Since(publishedAt) >= RepublishEvery) {
			r := Record{Addresses: addresses, At: time.Now().UTC()}
			put, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := p.Node.Publish(put, p.Key, p.Fingerprint, r)
			cancel()
			switch {
			case err == nil:
				if changed || failures > 0 {
					log.Printf("Discovery: published this server's addresses in the DHT: %v", addresses)
				}
				p.mu.Lock()
				p.last = r
				p.mu.Unlock()
				publishedAt, failures = time.Now(), 0
			case ctx.Err() == nil:
				if failures++; failures == 1 || failures%12 == 0 {
					log.Printf("Discovery: publishing in the DHT: %v (tried again every %s)", err, CheckEvery)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(CheckEvery):
		}
	}
}

// Moved says whether the server moved from was to now, so its phones should be told at once: its IPv4 addresses
// (public_url, the router's, STUN's, the LAN's) changed. Global IPv6 addresses change by themselves (temporary
// addresses are new every day on Windows), so they count only for a server that has no IPv4 address. Nothing is
// known before the first time (was nil): not a move.
func Moved(was, now []string) bool {
	if was == nil {
		return false
	}
	notV6 := func(addresses []string) []string {
		var out []string
		for _, a := range addresses {
			if !strings.Contains(a, "[") {
				out = append(out, a)
			}
		}
		return out
	}
	if a, b := notV6(was), notV6(now); len(a) > 0 || len(b) > 0 {
		return !slices.Equal(a, b)
	}
	return !slices.Equal(was, now)
}
