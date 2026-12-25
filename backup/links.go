package backup

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
)

// Link is the Journal one user backs their account up into, as journals.json keeps it.
type Link struct {
	// The user's name there, and the Journal server's key (discovery.Fingerprint): the only server anything is sent to.
	Owner       string `json:"owner"`
	Fingerprint string `json:"fingerprint"`
	// Where it was found, host:port, the one that last worked first; and its key in the DHT, to find it again.
	Addresses    []string `json:"addresses"`
	DiscoveryKey string   `json:"discovery_key,omitempty"`
	// The certificate that Journal gave this server for this user, and its key, PEM.
	Certificate string    `json:"certificate"`
	Key         string    `json:"key"`
	ConnectedAt time.Time `json:"connected_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	// The user turned the backup off for now: files wait.
	Paused bool `json:"paused,omitempty"`
}

// name is how the database tells this Journal account from another of the same user's.
func (l Link) name() string { return l.Fingerprint + "/" + l.Owner }

func (l Link) certificate() (tls.Certificate, error) {
	return tls.X509KeyPair([]byte(l.Certificate), []byte(l.Key))
}

// links is journals.json: by user.
type links struct {
	path string
	mu   sync.Mutex
	all  map[string]Link
}

func openLinks(path string) (*links, error) {
	l := &links{path: path, all: map[string]Link{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &l.all); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

func (l *links) get(user string) (Link, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.all[user]
	return link, ok
}

func (l *links) users() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.all))
	for user := range l.all {
		out = append(out, user)
	}
	return out
}

// set keeps link as user's.
func (l *links) set(user string, link Link) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.save(user, &link)
}

// change changes user's link, unless it isn't the one whose certificate is of any more (they connected again, or
// disconnected).
func (l *links) change(user string, of Link, change func(*Link)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	link, ok := l.all[user]
	if !ok || link.Certificate != of.Certificate {
		return nil
	}
	change(&link)
	return l.save(user, &link)
}

func (l *links) remove(user string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.all[user]; !ok {
		return nil
	}
	return l.save(user, nil)
}

// save writes the file with user's link changed (nil: without it), and only then remembers it. Called under mu.
func (l *links) save(user string, link *Link) error {
	next := map[string]Link{}
	for u, other := range l.all {
		next[u] = other
	}
	if delete(next, user); link != nil {
		next[user] = *link
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := auth.WriteAtomic(l.path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	l.all = next
	return nil
}

// invite is a link the Journal app made (ptt://journal?code=…&id=…&key=…&address=…&user=…; journal-server-go,
// docs/talk.md).
type invite struct {
	code, fingerprint, key string
	addresses              []string
}

func parseInvite(link string) (invite, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "ptt" || u.Host != "journal" {
		return invite{}, errors.New("not a Journal link (ptt://journal?…)")
	}
	q := u.Query()
	i := invite{code: q.Get("code"), key: q.Get("key"), addresses: discovery.HostPorts(q["address"])}
	if i.fingerprint, err = discovery.ParseID(q.Get("id")); err != nil {
		return invite{}, fmt.Errorf("the link's server id: %w", err)
	}
	if i.code == "" {
		return invite{}, errors.New("the link has no code")
	}
	if i.key != "" {
		if _, err := discovery.ParseKey(i.key); err != nil {
			return invite{}, fmt.Errorf("the link's DHT key: %w", err)
		}
	}
	if len(i.addresses) > maxAddresses {
		i.addresses = i.addresses[:maxAddresses]
	}
	if len(i.addresses) == 0 && i.key == "" {
		return invite{}, errors.New("the link says nowhere to find the server")
	}
	return i, nil
}

// maxAddresses is how many addresses of one Journal are tried.
const maxAddresses = 12

// dialable says whether this server may connect to address (host:port, looked up), which a user's link or a Journal
// named: never this computer itself, link-local or multicast addresses, so a link can't make the server knock on its
// own hidden services. The home network is fine: a Journal is usually there, often on this very computer, which its
// own address in the network reaches.
func dialable(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}
