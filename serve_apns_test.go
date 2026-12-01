package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
)

// fakeAPNs is Apple's push service in a test, over HTTP/2 and TLS: it checks the provider token (an ES256 JWT signed
// by the .p8 key, with the Key ID and Team ID) and keeps the pushes it was sent, with the path they came by
// (production or sandbox).
type fakeAPNs struct {
	*httptest.Server
	key    *ecdsa.PrivateKey
	pushes chan apnsPush
	mu     sync.Mutex
	// The answers to give for a device token instead of 200: status and Apple's reason.
	answers map[string][2]any
}

type apnsPush struct {
	Sandbox  bool
	Token    string
	Header   http.Header
	Proto    int
	Payload  map[string]any
	Aps      map[string]any
	Kind     string
	PushType string
	Topic    string
	Priority string
}

const (
	fakeKeyID  = "ABC123DEFG"
	fakeTeamID = "TEAM123456"
)

func newFakeAPNs(t *testing.T) *fakeAPNs {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeAPNs{key: key, pushes: make(chan apnsPush, 100), answers: map[string][2]any{}}
	handler := func(sandbox bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("authorization"), "bearer ") || !f.validJWT(strings.TrimPrefix(r.Header.Get("authorization"), "bearer ")) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"reason":"InvalidProviderToken"}`)
				return
			}
			token := r.URL.Path[strings.LastIndex(r.URL.Path, "/3/device/")+len("/3/device/"):]
			f.mu.Lock()
			answer, ok := f.answers[token]
			f.mu.Unlock()
			if ok {
				w.WriteHeader(answer[0].(int))
				fmt.Fprintf(w, `{"reason":%q}`, answer[1])
				return
			}
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"reason":"PayloadEmpty"}`)
				return
			}
			p := apnsPush{Sandbox: sandbox, Token: token, Header: r.Header, Proto: r.ProtoMajor, Payload: payload,
				PushType: r.Header.Get("apns-push-type"), Topic: r.Header.Get("apns-topic"), Priority: r.Header.Get("apns-priority")}
			p.Aps, _ = payload["aps"].(map[string]any)
			p.Kind, _ = payload["kind"].(string)
			f.pushes <- p
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sandbox/3/device/", handler(true))
	mux.HandleFunc("POST /3/device/", handler(false))
	f.Server = httptest.NewUnstartedServer(mux)
	f.EnableHTTP2 = true
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

// validJWT checks an ES256 provider token signed by the fake's key.
func (f *fakeAPNs) validJWT(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	enc := base64.RawURLEncoding
	signature, err := enc.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(&f.key.PublicKey, digest[:], r, s) {
		return false
	}
	var header map[string]string
	var claims map[string]any
	h, _ := enc.DecodeString(parts[0])
	c, _ := enc.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return false
	}
	return header["alg"] == "ES256" && header["kid"] == fakeKeyID && claims["iss"] == fakeTeamID && claims["iat"] != nil
}

// keyFile writes the fake's key as Apple's .p8 download.
func (f *fakeAPNs) keyFile(t *testing.T) string {
	t.Helper()
	der, _ := x509.MarshalPKCS8PrivateKey(f.key)
	path := filepath.Join(t.TempDir(), "AuthKey_"+fakeKeyID+".p8")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	return path
}

func (f *fakeAPNs) answer(token string, status int, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[token] = [2]any{status, reason}
}

func (f *fakeAPNs) next(t *testing.T) apnsPush {
	t.Helper()
	select {
	case p := <-f.pushes:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no push to Apple in 5 seconds")
		return apnsPush{}
	}
}

func (f *fakeAPNs) none(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case p := <-f.pushes:
		t.Fatalf("an unexpected push to Apple: %+v", p)
	case <-time.After(wait):
	}
}

// newApplePushEnv is a test server with both FCM and APNs set up to reach their fakes.
func newApplePushEnv(t *testing.T) (*testEnv, *fakeFCM, *fakeAPNs) {
	t.Helper()
	fcm := newFakeFCM(t)
	apns := newFakeAPNs(t)
	account := fcm.serviceAccount(t)
	env := newTestEnv(t, func(c *auth.AppConfig) {
		c.FCM = &auth.FCMConfig{ServiceAccountFile: account, Endpoint: fcm.URL}
		c.APNS = &auth.APNSConfig{KeyFile: apns.keyFile(t), KeyID: fakeKeyID, TeamID: fakeTeamID,
			Endpoint: apns.URL, SandboxEndpoint: apns.URL + "/sandbox"}
	})
	env.relay.Push.Window = pushWindow
	env.relay.Push.RetryAfter = 10 * time.Millisecond
	// The fake's certificate is the test's own.
	env.relay.Push.Apple.(interface{ SetHTTP(*http.Client) }).SetHTTP(apns.Client())
	return env, fcm, apns
}

func (e *testEnv) registerApplePush(t *testing.T, p *phone, token string, notifications, sandbox bool, voip, talk any) gqlResponse {
	t.Helper()
	return e.graphql(t, p.client, `mutation($t: String, $n: Boolean!, $a: ApplePush) { registerPush(token: $t, notificationsEnabled: $n, apple: $a) }`,
		map[string]any{"t": token, "n": notifications, "a": map[string]any{"sandbox": sandbox, "voipToken": voip, "talkToken": talk}})
}

// An iPhone without /ws is woken through Apple's push service: a message as a visible alert its notification service
// extension rewrites, a call as a VoIP push, talk as a push-to-talk push, the rest as background pushes; an Android
// phone on the same server still through FCM. Development builds go to the sandbox.
func TestAnIPhoneIsWokenThroughAPNs(t *testing.T) {
	env, fcm, apns := newApplePushEnv(t)
	henPhone, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	if r := env.registerApplePush(t, danaPhone, "dana-apns", true, false, "dana-voip", "dana-ptt"); len(r.Errors) > 0 || string(r.Data["registerPush"]) != "true" {
		t.Fatalf("registerPush with apple: %s %+v", r.Data["registerPush"], r.Errors)
	}
	info := env.graphql(t, danaPhone.client, `{ serverInfo { push applePush } me { pushRegistered } }`, nil)
	if string(info.Data["serverInfo"]) != `{"push":true,"applePush":true}` || string(info.Data["me"]) != `{"pushRegistered":true}` {
		t.Fatalf("serverInfo and me: %s %+v", mustJSON(info.Data), info.Errors)
	}
	// hen's tablet stays connected: the sends go to it too (the sender's own devices), over /ws.
	env.closeSocket(t, danaSocket, danaPhone)

	// A message: an alert for the iPhone, with the extension's mutable-content.
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	p := apns.next(t)
	if p.Sandbox || p.Token != "dana-apns" || p.Proto != 2 || p.PushType != "alert" || p.Topic != "com.chencohen.ptt" ||
		p.Priority != "10" || p.Kind != "message" || p.Aps["mutable-content"] != float64(1) || p.Header.Get("apns-collapse-id") != "message" {
		t.Fatalf("the iPhone's message push: %+v", p)
	}
	if alert, _ := p.Aps["alert"].(map[string]any); alert["loc-key"] != "ios_push_message" {
		t.Fatalf("the alert's words: %+v", p.Aps)
	}

	// A call: a VoIP push to the PushKit token.
	time.Sleep(pushWindow + 50*time.Millisecond)
	henSocket.sendKind(t, pb.PushKind_PUSH_CALL, dev(danaPhone), dev(henTablet))
	if p := apns.next(t); p.Token != "dana-voip" || p.PushType != "voip" || p.Topic != "com.chencohen.ptt.voip" || p.Priority != "10" ||
		p.Kind != "call" || p.Header.Get("apns-expiration") == "" {
		t.Fatalf("the iPhone's call push: %+v", p)
	}
	// Talk: a push-to-talk push to the PushToTalk channel's token.
	time.Sleep(pushWindow + 50*time.Millisecond)
	henSocket.sendKind(t, pb.PushKind_PUSH_TALK, dev(danaPhone), dev(henTablet))
	if p := apns.next(t); p.Token != "dana-ptt" || p.PushType != "pushtotalk" || p.Topic != "com.chencohen.ptt.voip-ptt" || p.Kind != "talk" {
		t.Fatalf("the iPhone's talk push: %+v", p)
	}
	// Sync: a background push, which Apple takes only at priority 5.
	time.Sleep(pushWindow + 50*time.Millisecond)
	henSocket.sendKind(t, pb.PushKind_PUSH_SYNC, dev(danaPhone), dev(henTablet))
	if p := apns.next(t); p.Token != "dana-apns" || p.PushType != "background" || p.Priority != "5" || p.Kind != "sync" ||
		p.Aps["content-available"] != float64(1) || p.Aps["alert"] != nil {
		t.Fatalf("the iPhone's sync push: %+v", p)
	}

	// A development build without VoIP or PushToTalk tokens, notifications off: the sandbox, and a call is only a
	// background push.
	time.Sleep(pushWindow + 50*time.Millisecond)
	env.registerApplePush(t, danaPhone, "dana-dev", false, true, nil, nil)
	henSocket.sendKind(t, pb.PushKind_PUSH_CALL, dev(danaPhone), dev(henTablet))
	if p := apns.next(t); !p.Sandbox || p.Token != "dana-dev" || p.PushType != "background" || p.Kind != "call" {
		t.Fatalf("a development build's call push: %+v", p)
	}
	// An iPhone registered as Android again (no apple): FCM.
	time.Sleep(pushWindow + 50*time.Millisecond)
	env.registerPush(t, danaPhone, "dana-fcm", true)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	if m := fcm.next(t); m.Token != "dana-fcm" || m.Data["kind"] != "message" {
		t.Fatalf("after registering as FCM: %+v", m)
	}
	apns.none(t, 200*time.Millisecond)
	_, _ = henPhone, tabletSocket
}

// A token Apple answers as gone is dropped: a VoIP or push-to-talk token alone, the device token with the rest.
func TestAppleTokensAreDropped(t *testing.T) {
	env, _, apns := newApplePushEnv(t)
	_, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerApplePush(t, danaPhone, "dana-apns", true, false, "dana-voip", "dana-ptt")
	env.closeSocket(t, danaSocket, danaPhone)

	apns.answer("dana-voip", http.StatusGone, "Unregistered")
	henSocket.sendKind(t, pb.PushKind_PUSH_CALL, dev(danaPhone), dev(henTablet))
	waitFor(t, func() bool {
		d, _ := env.enrollment.Registry.Find(danaPhone.serial)
		return d.VoIPToken == "" && d.FCMToken == "dana-apns" && d.TalkToken == "dana-ptt" && d.Apple
	})

	apns.answer("dana-apns", http.StatusBadRequest, "BadDeviceToken")
	time.Sleep(pushWindow + 50*time.Millisecond)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	waitFor(t, func() bool {
		d, _ := env.enrollment.Registry.Find(danaPhone.serial)
		return d.FCMToken == "" && d.TalkToken == "" && !d.Apple && !d.NotificationsEnabled
	})

	// A bad token of any of the three is refused.
	if code := errorCode(env.registerApplePush(t, danaPhone, "ok", true, false, "with space", nil)); code != "INVALID_TOKEN" {
		t.Fatalf("a VoIP token with a space: %s", code)
	}
	_ = tabletSocket
}

// Without apns in config.json iPhones get no pushes, Android phones still do, and serverInfo.applePush says so.
func TestNoAPNsNoApplePush(t *testing.T) {
	env, fcm := newPushEnv(t)
	_, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerApplePush(t, danaPhone, "dana-apns", true, false, nil, nil)
	env.registerPush(t, henTablet, "tablet-fcm", true)
	if info := env.graphql(t, danaPhone.client, `{ serverInfo { applePush } }`, nil); string(info.Data["serverInfo"]) != `{"applePush":false}` {
		t.Fatalf("serverInfo: %s", info.Data["serverInfo"])
	}
	env.closeSocket(t, danaSocket, danaPhone)
	env.closeSocket(t, tabletSocket, henTablet)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	if m := fcm.next(t); m.Token != "tablet-fcm" {
		t.Fatalf("the Android tablet's push: %+v", m)
	}
	fcm.none(t, 200*time.Millisecond)
	if d, _ := env.enrollment.Registry.Find(danaPhone.serial); d.FCMToken != "dana-apns" {
		t.Fatalf("the iPhone's token was dropped without APNs: %+v", d)
	}
}
