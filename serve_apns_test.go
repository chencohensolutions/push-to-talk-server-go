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

// fakeAPNs is Apple's push service in a test, at /prod and /sandbox: it checks the provider token (ES256, the key
// id and team) and keeps the pushes it was sent.
type fakeAPNs struct {
	*httptest.Server
	key    *ecdsa.PrivateKey
	pushes chan applePush
	mu     sync.Mutex
	// The answers to give for a token instead of 200: status and Apple's reason.
	answers map[string][2]string
}

type applePush struct {
	Sandbox                                         bool
	Token                                           string
	PushType, Topic, Priority, Expiration, Collapse string
	Payload                                         map[string]any
}

func newFakeAPNs(t *testing.T) *fakeAPNs {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeAPNs{key: key, pushes: make(chan applePush, 100), answers: map[string][2]string{}}
	handler := func(sandbox bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !f.validJWT(strings.TrimPrefix(r.Header.Get("authorization"), "bearer ")) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"reason":"InvalidProviderToken"}`)
				return
			}
			token := r.PathValue("token")
			f.mu.Lock()
			answer, ok := f.answers[token]
			f.mu.Unlock()
			if ok {
				w.WriteHeader(map[string]int{"410": 410, "400": 400, "503": 503}[answer[0]])
				fmt.Fprintf(w, `{"reason":%q}`, answer[1])
				return
			}
			p := applePush{Sandbox: sandbox, Token: token, PushType: r.Header.Get("apns-push-type"),
				Topic: r.Header.Get("apns-topic"), Priority: r.Header.Get("apns-priority"),
				Expiration: r.Header.Get("apns-expiration"), Collapse: r.Header.Get("apns-collapse-id")}
			if err := json.NewDecoder(r.Body).Decode(&p.Payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"reason":"PayloadEmpty"}`)
				return
			}
			f.pushes <- p
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /prod/3/device/{token}", handler(false))
	mux.HandleFunc("POST /sandbox/3/device/{token}", handler(true))
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// validJWT checks a provider token signed by the key, for key KEY123 of team TEAM456.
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
	return header["alg"] == "ES256" && header["kid"] == "KEY123" && claims["iss"] == "TEAM456" && claims["iat"] != nil
}

// keyFile writes the key as Apple's developer account gives it: AuthKey_<key id>.p8, PKCS #8 PEM.
func (f *fakeAPNs) keyFile(t *testing.T) string {
	t.Helper()
	der, _ := x509.MarshalPKCS8PrivateKey(f.key)
	path := filepath.Join(t.TempDir(), "AuthKey_KEY123.p8")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	return path
}

func (f *fakeAPNs) answer(token, status, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[token] = [2]string{status, reason}
}

func (f *fakeAPNs) next(t *testing.T) applePush {
	t.Helper()
	select {
	case p := <-f.pushes:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no APNs push in 5 seconds")
		return applePush{}
	}
}

func (f *fakeAPNs) none(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case p := <-f.pushes:
		t.Fatalf("an unexpected APNs push: %+v", p)
	case <-time.After(wait):
	}
}

// newApplePushEnv is a test server with APNs set up to reach the fake, and no FCM.
func newApplePushEnv(t *testing.T) (*testEnv, *fakeAPNs) {
	t.Helper()
	apns := newFakeAPNs(t)
	key := apns.keyFile(t)
	env := newTestEnv(t, func(c *auth.AppConfig) {
		c.APNs = &auth.APNsConfig{KeyFile: key, TeamID: "TEAM456", Endpoint: apns.URL + "/prod",
			SandboxEndpoint: apns.URL + "/sandbox"}
	})
	env.relay.Push.Window = pushWindow
	env.relay.Push.RetryAfter = 10 * time.Millisecond
	return env, apns
}

func (e *testEnv) registerApplePush(t *testing.T, p *phone, push any, notifications bool) gqlResponse {
	t.Helper()
	return e.graphql(t, p.client, `mutation($p: ApplePushInput, $n: Boolean!) { registerApplePush(push: $p, notificationsEnabled: $n) }`,
		map[string]any{"p": push, "n": notifications})
}

// An iPhone without /ws is woken through APNs: a message as an alert its extension rewrites, a call as a VoIP push,
// talk as a PushToTalk push once it has a channel (an alert before), a sync as a background push, warm not at all.
// The server runs with APNs alone, without FCM.
func TestAnIPhoneIsWokenThroughAPNs(t *testing.T) {
	env, apns := newApplePushEnv(t)
	_, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	if r := env.registerApplePush(t, danaPhone, map[string]any{"token": "aa11", "voipToken": "bb22", "sandbox": true}, true); string(r.Data["registerApplePush"]) != "true" {
		t.Fatalf("registerApplePush: %s %+v", r.Data["registerApplePush"], r.Errors)
	}
	info := env.graphql(t, danaPhone.client, `{ serverInfo { push applePush } me { pushRegistered notificationsEnabled } }`, nil)
	if string(info.Data["serverInfo"]) != `{"push":false,"applePush":true}` || string(info.Data["me"]) != `{"pushRegistered":true,"notificationsEnabled":true}` {
		t.Fatalf("serverInfo and me: %s %+v", mustJSON(info.Data), info.Errors)
	}
	env.closeSocket(t, danaSocket, danaPhone)
	env.closeSocket(t, tabletSocket, henTablet)
	send := func(kind pb.PushKind) {
		time.Sleep(pushWindow + 50*time.Millisecond)
		henSocket.sendKind(t, kind, dev(danaPhone), dev(henTablet))
	}

	send(pb.PushKind_PUSH_MESSAGE)
	p := apns.next(t)
	aps, _ := p.Payload["aps"].(map[string]any)
	alert, _ := aps["alert"].(map[string]any)
	if !p.Sandbox || p.Token != "aa11" || p.PushType != "alert" || p.Topic != "com.chencohen.ptt" || p.Priority != "10" ||
		p.Payload["kind"] != "message" || alert["loc-key"] != "push_message" || aps["mutable-content"] != float64(1) {
		t.Fatalf("a message: %+v", p)
	}

	send(pb.PushKind_PUSH_CALL)
	if p := apns.next(t); p.Token != "bb22" || p.PushType != "voip" || p.Topic != "com.chencohen.ptt.voip" ||
		p.Priority != "10" || p.Expiration == "0" || p.Payload["kind"] != "call" {
		t.Fatalf("a call: %+v", p)
	}

	send(pb.PushKind_PUSH_TALK)
	if p := apns.next(t); p.Token != "aa11" || p.PushType != "alert" || p.Collapse != "talk" || p.Payload["kind"] != "talk" {
		t.Fatalf("talk without a PushToTalk channel: %+v", p)
	}
	env.registerApplePush(t, danaPhone, map[string]any{"token": "aa11", "voipToken": "bb22", "pushToTalkToken": "cc33", "sandbox": true}, true)
	send(pb.PushKind_PUSH_TALK)
	if p := apns.next(t); p.Token != "cc33" || p.PushType != "pushtotalk" || p.Topic != "com.chencohen.ptt.voip-ptt" ||
		p.Expiration != "0" || p.Payload["kind"] != "talk" {
		t.Fatalf("talk with a PushToTalk channel: %+v", p)
	}

	send(pb.PushKind_PUSH_WARM)
	apns.none(t, pushWindow+100*time.Millisecond)

	send(pb.PushKind_PUSH_SYNC)
	p = apns.next(t)
	aps, _ = p.Payload["aps"].(map[string]any)
	if p.PushType != "background" || p.Priority != "5" || aps["content-available"] != float64(1) || p.Payload["kind"] != "sync" {
		t.Fatalf("a sync: %+v", p)
	}

	// Notifications off: a message is a background push.
	env.registerApplePush(t, danaPhone, map[string]any{"token": "aa11", "sandbox": false}, false)
	send(pb.PushKind_PUSH_MESSAGE)
	if p := apns.next(t); p.Sandbox || p.PushType != "background" || p.Payload["kind"] != "message" {
		t.Fatalf("a message with notifications off, a store build: %+v", p)
	}
}

// A token Apple answers as gone is dropped alone; registerApplePush checks its tokens; registering an FCM token
// drops the APNs ones and the other way round; revoking clears them.
func TestAppleTokensAreKeptAndDropped(t *testing.T) {
	env, apns := newApplePushEnv(t)
	henPhone, henTablet, danaPhone, henSocket, tabletSocket, danaSocket := pushedPair(t, env)
	env.registerApplePush(t, danaPhone, map[string]any{"token": "aa11", "voipToken": "bb22", "sandbox": true}, true)
	env.closeSocket(t, danaSocket, danaPhone)
	env.closeSocket(t, tabletSocket, henTablet)

	apns.answer("bb22", "410", "Unregistered")
	henSocket.sendKind(t, pb.PushKind_PUSH_CALL, dev(danaPhone), dev(henTablet))
	waitFor(t, func() bool {
		d, _ := env.enrollment.Registry.Find(danaPhone.serial)
		return d.Apple != nil && d.Apple.VoIPToken == "" && d.Apple.Token == "aa11" && d.NotificationsEnabled
	})
	apns.answer("aa11", "400", "BadDeviceToken")
	time.Sleep(pushWindow + 50*time.Millisecond)
	henSocket.sendKind(t, pb.PushKind_PUSH_MESSAGE, dev(danaPhone), dev(henTablet))
	waitFor(t, func() bool {
		d, _ := env.enrollment.Registry.Find(danaPhone.serial)
		return d.Apple == nil && !d.NotificationsEnabled
	})

	for _, bad := range []map[string]any{{"token": "xyz", "sandbox": false}, {"token": "aa1", "sandbox": false},
		{"token": "aa11", "voipToken": strings.Repeat("ab", 101), "sandbox": false}} {
		if code := errorCode(env.registerApplePush(t, henPhone, bad, true)); code != "INVALID_TOKEN" {
			t.Fatalf("registerApplePush(%v): %s", bad, code)
		}
	}

	// A token moves to the device that registers it last.
	env.registerApplePush(t, henTablet, map[string]any{"token": "dd44", "sandbox": false}, true)
	env.registerApplePush(t, henPhone, map[string]any{"token": "dd44", "sandbox": false}, true)
	if d, _ := env.enrollment.Registry.Find(henTablet.serial); d.Apple != nil || d.NotificationsEnabled {
		t.Fatalf("the tablet kept a token the phone took: %+v", d)
	}

	// FCM and APNs replace each other; null clears.
	env.registerPush(t, henPhone, "phone-fcm", true)
	if d, _ := env.enrollment.Registry.Find(henPhone.serial); d.Apple != nil || d.FCMToken != "phone-fcm" {
		t.Fatalf("FCM after APNs: %+v", d)
	}
	env.registerApplePush(t, henPhone, map[string]any{"token": "ee55", "sandbox": false}, true)
	if d, _ := env.enrollment.Registry.Find(henPhone.serial); d.Apple == nil || d.FCMToken != "" {
		t.Fatalf("APNs after FCM: %+v", d)
	}
	env.registerApplePush(t, henPhone, nil, true)
	if d, _ := env.enrollment.Registry.Find(henPhone.serial); d.Apple != nil || d.NotificationsEnabled {
		t.Fatalf("null: %+v", d)
	}

	// Revoking clears them.
	env.registerApplePush(t, henTablet, map[string]any{"token": "ff66", "sandbox": false}, true)
	var data struct{ RevokeDevice adminDevice }
	if err := adminQuery(env.adminConfig, `mutation($s: String!) { revokeDevice(serial: $s) { serial } }`,
		map[string]any{"s": henTablet.serial}, &data); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(env.config.DevicesFile)
	if strings.Contains(string(saved), "ff66") {
		t.Fatal("devices.json still holds the revoked tablet's APNs token")
	}
}

// Without apns in config.json, registerApplePush still stores the tokens and serverInfo.applePush is false.
func TestNoAPNsNoApplePush(t *testing.T) {
	env := newTestEnv(t)
	env.addUser(t, "dana")
	danaPhone := env.phone(t, "dana")
	if r := env.registerApplePush(t, danaPhone, map[string]any{"token": "aa11", "sandbox": true}, true); string(r.Data["registerApplePush"]) != "true" {
		t.Fatalf("registerApplePush: %+v", r)
	}
	if r := env.graphql(t, danaPhone.client, `{ serverInfo { applePush } }`, nil); string(r.Data["serverInfo"]) != `{"applePush":false}` {
		t.Fatalf("serverInfo: %s", r.Data["serverInfo"])
	}
}
