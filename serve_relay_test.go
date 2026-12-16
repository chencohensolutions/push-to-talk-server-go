package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/livekit"
	"github.com/coder/websocket"
	lkp "github.com/livekit/protocol/livekit"
	"google.golang.org/protobuf/proto"
)

// For networks that let only the server's port (or 443) out: the server's port passes TURN over TCP to LiveKit's
// relay, still serves HTTPS on the same port, closes anything else, and /rtc's join answer names the relay at the
// address the phone reached the server at.
func TestLiveKitsRelayThroughTheServersPort(t *testing.T) {
	env := newTestEnv(t)
	env.addUsers(t, "hen")
	hen := env.phone(t, "hen")

	// LiveKit's signalling: a join answer naming its relay, then an echo of what the phone sends.
	signalling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != "room-token" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		join, _ := proto.Marshal(&lkp.SignalResponse{Message: &lkp.SignalResponse_Join{Join: &lkp.JoinResponse{
			IceServers: []*lkp.ICEServer{{Urls: []string{"turns:" + livekit.TURNDomain + ":443?transport=tcp"},
				Username: "user", Credential: "pass"}}}}})
		ws.Write(r.Context(), websocket.MessageBinary, join)
		kind, data, err := ws.Read(r.Context())
		if err == nil {
			ws.Write(r.Context(), kind, data)
		}
		ws.Close(websocket.StatusNormalClosure, "")
	}))
	t.Cleanup(signalling.Close)

	// LiveKit's relay: echoes the bytes it gets.
	turn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { turn.Close() })
	go func() {
		for {
			c, err := turn.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	target, _ := url.Parse(signalling.URL)
	env.server.rtc = newRTCProxy(target, true)
	env.server.turnAddr = turn.Addr().String()
	public := httptest.NewUnstartedServer(env.server.newMux())
	public.Listener = newRelayListener(public.Listener, env.server.turnAddr)
	public.TLS = env.public.TLS
	public.StartTLS()
	t.Cleanup(public.Close)
	address := strings.TrimPrefix(public.URL, "https://")

	// The join answer names the relay at this address, with LiveKit's credentials; the rest passes as it was.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.roots,
		Certificates: []tls.Certificate{hen.cert}, NextProtos: []string{"http/1.1"}}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://"+address+"/rtc?access_token=room-token", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	_, data, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var answer lkp.SignalResponse
	if err := proto.Unmarshal(data, &answer); err != nil {
		t.Fatal(err)
	}
	ice := answer.GetJoin().GetIceServers()
	if len(ice) != 1 || ice[0].Urls[0] != "turn:"+address+"?transport=tcp" || ice[0].Username != "user" || ice[0].Credential != "pass" {
		t.Fatalf("the join answer's ICE servers: %v", ice)
	}
	ws.Write(ctx, websocket.MessageBinary, []byte("offer"))
	if _, data, err := ws.Read(ctx); err != nil || string(data) != "offer" {
		t.Fatalf("a message through /rtc: %q %v", data, err)
	}

	// LiveKit's refusal reaches the phone as LiveKit gave it.
	if _, resp, err := websocket.Dial(ctx, "wss://"+address+"/rtc?access_token=wrong", &websocket.DialOptions{HTTPClient: client}); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a refused join: %v %v", resp, err)
	}
	// Without a certificate, /rtc isn't reached.
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.roots, NextProtos: []string{"http/1.1"}}}}
	if _, resp, err := websocket.Dial(ctx, "wss://"+address+"/rtc?access_token=room-token", &websocket.DialOptions{HTTPClient: anonymous}); err == nil || resp == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatalf("/rtc without a certificate: %v %v", resp, err)
	}

	// A connection that opens with a STUN message reaches the relay through the server's port.
	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun[0:2], 0x0003) // Allocate
	binary.BigEndian.PutUint32(stun[4:8], stunCookie)
	copy(stun[8:], "transaction!")
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(stun)
	back := make([]byte, len(stun))
	if _, err := io.ReadFull(c, back); err != nil || string(back) != string(stun) {
		t.Fatalf("through the relay: %q %v", back, err)
	}

	// Anything else is closed without an answer.
	junk, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer junk.Close()
	junk.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(junk, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if n, err := junk.Read(make([]byte, 64)); n != 0 || err == nil {
		t.Fatalf("plain HTTP on the server's port: %d bytes, %v", n, err)
	}
}
