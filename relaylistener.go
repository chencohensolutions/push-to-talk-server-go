package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// relayListener is the server's port as http.Server sees it: it hands on the connections that open with TLS (the
// phones' HTTPS, 0x16), and passes those that open with a STUN message to LiveKit's relay (TURN over TCP, turn,
// "127.0.0.1:7883"), so a phone whose network lets only the server's port or 443 out still has live audio
// (docs/install.md, "LiveKit"). Anything else is closed. The relay checks LiveKit's own credentials, which only a
// phone in a room has, and passes media only to LiveKit's ports on this machine.
type relayListener struct {
	net.Listener
	turn  string // "" passes nothing to the relay
	conns chan net.Conn
	errs  chan error
	done  chan struct{}
	close sync.Once
	slots chan struct{} // relayed connections at once
}

const (
	// firstBytesWait is how long a new connection has to send its first bytes.
	firstBytesWait = 10 * time.Second
	// maxRelayed is the most connections passed to the relay at once: a few per phone in a live room or call.
	maxRelayed = 64
	// stunCookie is every STUN message's magic cookie, its bytes 4 to 8 (RFC 5389).
	stunCookie = 0x2112A442
)

func newRelayListener(inner net.Listener, turn string) net.Listener {
	l := &relayListener{Listener: inner, turn: turn, conns: make(chan net.Conn), errs: make(chan error, 1),
		done: make(chan struct{}), slots: make(chan struct{}, maxRelayed)}
	go l.acceptLoop()
	return l
}

func (l *relayListener) acceptLoop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errs <- err:
			case <-l.done:
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond) // a passing error (too many open files): http.Server waits too
			continue
		}
		go l.sort(c)
	}
}

// sort reads a new connection's first bytes, without taking them, and hands it on, relays it, or closes it.
func (l *relayListener) sort(c net.Conn) {
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(firstBytesWait))
	first, err := r.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if first[0] == 0x16 { // a TLS handshake record
		c.SetReadDeadline(time.Time{})
		select {
		case l.conns <- &peekedConn{Conn: c, r: r}:
		case <-l.done:
			c.Close()
		}
		return
	}
	head, err := r.Peek(8)
	c.SetReadDeadline(time.Time{})
	if l.turn == "" || err != nil || head[0]&0xC0 != 0 || binary.BigEndian.Uint32(head[4:8]) != stunCookie {
		c.Close()
		return
	}
	l.relay(c, r)
}

// relay passes c to LiveKit's relay until either side ends.
func (l *relayListener) relay(c net.Conn, r *bufio.Reader) {
	defer c.Close()
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	default:
		log.Printf("Relay: %d connections already; refused %s", maxRelayed, c.RemoteAddr())
		return
	}
	turn, err := net.DialTimeout("tcp", l.turn, 5*time.Second)
	if err != nil {
		log.Printf("Relay: LiveKit's relay at %s: %v", l.turn, err)
		return
	}
	defer turn.Close()
	started := time.Now()
	log.Printf("Relay: live audio from %s through the server's port", c.RemoteAddr())
	both := make(chan struct{}, 2)
	go func() { io.Copy(turn, r); both <- struct{}{} }()
	go func() { io.Copy(c, turn); both <- struct{}{} }()
	<-both
	log.Printf("Relay: %s ended after %s", c.RemoteAddr(), time.Since(started).Round(time.Second))
}

func (l *relayListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *relayListener) Close() error {
	l.close.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// peekedConn reads the bytes relayListener looked at first, then the rest.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
