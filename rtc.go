package main

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/livekit"
	"github.com/coder/websocket"
)

// rtcProxy passes /rtc to LiveKit's signalling. Plain requests (/rtc/validate) go through a reverse proxy. With
// LiveKit's relay on, the WebSocket is passed message by message instead, so the join and reconnect answers can name
// the relay at the address this phone reached the server at (livekit.RewriteICE); without it, the reverse proxy
// passes the WebSocket too.
type rtcProxy struct {
	target *url.URL // LiveKit's signalling, http://127.0.0.1:7880
	proxy  http.Handler
	relay  bool
}

func newRTCProxy(target *url.URL, relay bool) *rtcProxy {
	return &rtcProxy{target: target, proxy: httputil.NewSingleHostReverseProxy(target), relay: relay}
}

// rtcMessageBytes is the largest signalling message passed either way.
const rtcMessageBytes = 4 << 20

func (p *rtcProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := livekit.RelayHost(r.Host)
	if !p.relay || host == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		p.proxy.ServeHTTP(w, r)
		return
	}
	upstream := *p.target
	upstream.Scheme = strings.Replace(upstream.Scheme, "http", "ws", 1)
	upstream.Path = strings.TrimSuffix(upstream.Path, "/") + r.URL.Path
	upstream.RawQuery = r.URL.RawQuery
	header := http.Header{}
	for _, name := range []string{"Authorization", "User-Agent"} {
		if v := r.Header.Get(name); v != "" {
			header.Set(name, v)
		}
	}
	dial, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	lk, resp, err := websocket.Dial(dial, upstream.String(), &websocket.DialOptions{HTTPHeader: header})
	cancel()
	if err != nil {
		// LiveKit's refusal (a bad token, a full room) goes to the phone as LiveKit gave it.
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
			w.WriteHeader(resp.StatusCode)
			w.Write(body)
			return
		}
		log.Printf("/rtc: LiveKit: %v", err)
		http.Error(w, "LiveKit isn't answering", http.StatusBadGateway)
		return
	}
	defer lk.CloseNow()
	// Phones send no Origin; the certificate (identify) is what lets them in.
	phone, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		lk.Close(websocket.StatusGoingAway, "")
		return
	}
	defer phone.CloseNow()
	lk.SetReadLimit(rtcMessageBytes)
	phone.SetReadLimit(rtcMessageBytes)

	ctx, stop := context.WithCancel(r.Context())
	defer stop()
	done := make(chan error, 2)
	go func() { done <- pass(ctx, phone, lk, nil) }()
	go func() {
		done <- pass(ctx, lk, phone, func(m []byte) []byte { return livekit.RewriteICE(m, host) })
	}()
	err = <-done
	stop()
	code := websocket.CloseStatus(err)
	if code == -1 {
		code = websocket.StatusGoingAway
	}
	phone.Close(code, "")
	lk.Close(code, "")
}

// pass copies messages from one WebSocket to the other until either ends, changing binary ones with change.
func pass(ctx context.Context, from, to *websocket.Conn, change func([]byte) []byte) error {
	for {
		kind, data, err := from.Read(ctx)
		if err != nil {
			return err
		}
		if kind == websocket.MessageBinary && change != nil {
			data = change(data)
		}
		if err := to.Write(ctx, kind, data); err != nil {
			return err
		}
	}
}
