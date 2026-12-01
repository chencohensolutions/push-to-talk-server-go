package push

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/enroll"
)

const (
	// DefaultAPNSEndpoint and DefaultAPNSSandboxEndpoint are Apple's push service, for App Store and TestFlight builds
	// and for development builds.
	DefaultAPNSEndpoint        = "https://api.push.apple.com"
	DefaultAPNSSandboxEndpoint = "https://api.sandbox.push.apple.com"
	// apnsTokenFor is how long a provider token is used: Apple refuses one older than an hour, and one renewed more
	// often than every 20 minutes.
	apnsTokenFor = 45 * time.Minute
)

// APNs sends pushes to iPhones through Apple's push service (HTTP/2), signed in with a provider token: a JWT signed
// ES256 by the account's .p8 key, renewed every 45 minutes. Standard library only. What a push carries is still only
// its kind: a message's words are fetched and decrypted on the phone (its notification service extension).
type APNs struct {
	key      *ecdsa.PrivateKey
	keyID    string
	teamID   string
	bundleID string
	endpoint string
	sandbox  string
	HTTP     *http.Client
	Now      func() time.Time

	mu      sync.Mutex
	token   string
	created time.Time
}

// LoadAPNs reads the .p8 key at path. bundleID, endpoint and sandbox may be "" for the defaults.
func LoadAPNs(path, keyID, teamID, bundleID, endpoint, sandbox string) (*APNs, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := parseECKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(keyID) != 10 || len(teamID) != 10 {
		return nil, errors.New("key_id and team_id are the 10-character ids Apple shows with the key and the account")
	}
	if bundleID == "" {
		bundleID = "com.chencohen.ptt"
	}
	if endpoint == "" {
		endpoint = DefaultAPNSEndpoint
	}
	if sandbox == "" {
		sandbox = DefaultAPNSSandboxEndpoint
	}
	return &APNs{key: key, keyID: keyID, teamID: teamID, bundleID: bundleID,
		endpoint: strings.TrimRight(endpoint, "/"), sandbox: strings.TrimRight(sandbox, "/"),
		HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}, nil
}

// SetHTTP replaces the HTTP client (tests: a fake service's certificate).
func (a *APNs) SetHTTP(c *http.Client) { a.HTTP = c }

// BundleID is the app the pushes are for.
func (a *APNs) BundleID() string { return a.bundleID }

// parseECKey reads a .p8 file: a PKCS#8 P-256 private key in PEM.
func parseECKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a .p8 key (no PEM block)")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a .p8 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an APNs key (not EC P-256)")
	}
	return key, nil
}

// providerToken is the JWT Apple's push service takes, made anew after apnsTokenFor or when Apple refused it.
func (a *APNs) providerToken() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	if a.token != "" && now.Sub(a.created) < apnsTokenFor {
		return a.token, nil
	}
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": a.teamID, "iat": now.Unix()})
	unsigned := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	// JWS ES256: r and s, 32 bytes each, not DER.
	signature := append(pad32(r), pad32(s)...)
	a.token, a.created = unsigned+"."+b64(signature), now
	return a.token, nil
}

func (a *APNs) forgetToken() {
	a.mu.Lock()
	a.token = ""
	a.mu.Unlock()
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func pad32(n *big.Int) []byte {
	out := make([]byte, 32)
	n.FillBytes(out)
	return out
}

// apnsPush is one request to Apple: to which token, as what kind of push, with what payload.
type apnsPush struct {
	token    string
	pushType string // alert, background, voip, pushtotalk
	topic    string
	priority int
	expires  time.Time // zero: Apple's default (kept until delivered, best effort)
	collapse string
	payload  map[string]any
}

// pushFor is how a wake-up of kind m goes to target, an iPhone (docs/messaging.md, "Push to iPhones"):
//   - a message shown as a notification: a visible alert the phone's notification service extension rewrites with
//     the decrypted message (mutable-content), the server never knowing more than "a message";
//   - a call: a VoIP push (PushKit), which iOS hands to the app at once to report the call to CallKit;
//   - talk: a push-to-talk push to the app's PushToTalk channel, which wakes it to play the burst;
//   - everything else (sync, a message without notifications, warm, media, app_update), and a call or talk without
//     their token: a background push, which iOS may hold back or merge.
func (a *APNs) pushFor(target enroll.Device, m Wake, now time.Time) apnsPush {
	expires := time.Time{}
	if m.TTL > 0 {
		expires = now.Add(m.TTL)
	}
	data := map[string]any{"kind": m.Kind}
	switch {
	case m.Kind == Call.String() && target.VoIPToken != "":
		return apnsPush{token: target.VoIPToken, pushType: "voip", topic: a.bundleID + ".voip", priority: 10, expires: expires, payload: data}
	case m.Kind == Talk.String() && target.TalkToken != "":
		return apnsPush{token: target.TalkToken, pushType: "pushtotalk", topic: a.bundleID + ".voip-ptt", priority: 10, expires: expires, payload: data}
	case (m.Kind == Message.String() || m.Kind == Call.String() || m.Kind == Talk.String()) && target.NotificationsEnabled:
		// The words are the extension's: these are only shown if the phone couldn't fetch the message in time.
		data["aps"] = map[string]any{
			"alert":           map[string]any{"loc-key": "ios_push_" + m.Kind},
			"sound":           "default",
			"mutable-content": 1,
			"thread-id":       m.Kind,
		}
		return apnsPush{token: target.FCMToken, pushType: "alert", topic: a.bundleID, priority: 10, expires: expires, collapse: m.Kind, payload: data}
	}
	data["aps"] = map[string]any{"content-available": 1}
	// Apple takes a background push only at priority 5.
	return apnsPush{token: target.FCMToken, pushType: "background", topic: a.bundleID, priority: 5, expires: expires, collapse: m.Kind, payload: data}
}

// SendApple sends the wake-up m to target, an iPhone. ErrUnregistered names the token Apple answered as gone
// (UnregisteredError), RetryError a failure worth trying again.
func (a *APNs) SendApple(ctx context.Context, target enroll.Device, m Wake) error {
	p := a.pushFor(target, m, a.Now())
	body, err := json.Marshal(p.payload)
	if err != nil {
		return err
	}
	base := a.endpoint
	if target.APNSSandbox {
		base = a.sandbox
	}
	for attempt := 0; ; attempt++ {
		token, err := a.providerToken()
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+p.token, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("authorization", "bearer "+token)
		req.Header.Set("apns-topic", p.topic)
		req.Header.Set("apns-push-type", p.pushType)
		req.Header.Set("apns-priority", fmt.Sprint(p.priority))
		if !p.expires.IsZero() {
			req.Header.Set("apns-expiration", fmt.Sprint(p.expires.Unix()))
		}
		if p.collapse != "" {
			req.Header.Set("apns-collapse-id", p.collapse)
		}
		req.Header.Set("content-type", "application/json")
		resp, err := a.HTTP.Do(req)
		if err != nil {
			return RetryError{err}
		}
		answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		var reason struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(answer, &reason)
		switch {
		case resp.StatusCode == http.StatusOK:
			return nil
		case resp.StatusCode == http.StatusGone, reason.Reason == "BadDeviceToken", reason.Reason == "Unregistered",
			reason.Reason == "DeviceTokenNotForTopic":
			return UnregisteredError{Token: p.token, Reason: fmt.Sprintf("%d %s", resp.StatusCode, reason.Reason)}
		case resp.StatusCode == http.StatusForbidden && reason.Reason == "ExpiredProviderToken" && attempt == 0:
			a.forgetToken()
			continue
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			return RetryError{fmt.Errorf("APNs: %d %s", resp.StatusCode, reason.Reason)}
		default:
			return fmt.Errorf("APNs: %d %s", resp.StatusCode, reason.Reason)
		}
	}
}

// UnregisteredError is a token Apple answered as gone or not this app's: Token should be dropped (it may be the
// device's VoIP or push-to-talk token only). It is ErrUnregistered.
type UnregisteredError struct {
	Token  string
	Reason string
}

func (e UnregisteredError) Error() string {
	return fmt.Sprintf("%v (APNs %s)", ErrUnregistered, e.Reason)
}

func (e UnregisteredError) Is(target error) bool { return target == ErrUnregistered }
