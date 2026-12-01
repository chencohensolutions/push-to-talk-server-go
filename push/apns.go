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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// AppleEndpoint is APNs for apps from TestFlight and the App Store; AppleSandboxEndpoint for builds Xcode installs
	// (the app's aps-environment is "development"). Each device says which it is (registerApplePush's sandbox).
	AppleEndpoint        = "https://api.push.apple.com"
	AppleSandboxEndpoint = "https://api.sandbox.push.apple.com"
	// appleTokenLife is how long a provider token is used. Apple refuses one older than an hour, and one made more
	// often than every 20 minutes.
	appleTokenLife = 40 * time.Minute
)

// APNs sends pushes to iPhones through Apple's HTTP/2 API, signed in with a token-based key (a .p8 file from the
// Apple developer account, Certificates, Identifiers & Profiles › Keys): a JWT signed ES256 by the key, made again
// every 40 minutes. Standard library only; Go's HTTP client speaks HTTP/2 to Apple by itself.
type APNs struct {
	key      *ecdsa.PrivateKey
	keyID    string
	teamID   string
	bundleID string
	endpoint string
	sandbox  string
	HTTP     *http.Client
	Now      func() time.Time

	mu     sync.Mutex
	token  string
	signed time.Time
}

// LoadAPNs reads the key file at path. keyID may be "" when the file has Apple's name, AuthKey_<key id>.p8. endpoint
// and sandbox override Apple's two addresses (tests); "" keeps them.
func LoadAPNs(path, keyID, teamID, bundleID, endpoint, sandbox string) (*APNs, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s isn't a PEM key: download it from the Apple developer account, Keys", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s isn't an APNs key (P-256)", path)
	}
	if keyID == "" {
		name := filepath.Base(path)
		if strings.HasPrefix(name, "AuthKey_") && strings.HasSuffix(name, ".p8") {
			keyID = strings.TrimSuffix(strings.TrimPrefix(name, "AuthKey_"), ".p8")
		}
	}
	if keyID == "" {
		return nil, fmt.Errorf("apns needs key_id: the key's id, as Apple shows it (its file is AuthKey_<key id>.p8)")
	}
	if teamID == "" {
		return nil, fmt.Errorf("apns needs team_id: the Apple developer account's team id (Membership details)")
	}
	if bundleID == "" {
		return nil, fmt.Errorf("apns needs bundle_id: the iPhone app's bundle id")
	}
	if endpoint == "" {
		endpoint = AppleEndpoint
	}
	if sandbox == "" {
		sandbox = AppleSandboxEndpoint
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	return &APNs{key: key, keyID: keyID, teamID: teamID, bundleID: bundleID,
		endpoint: strings.TrimSuffix(endpoint, "/"), sandbox: strings.TrimSuffix(sandbox, "/"),
		HTTP: &http.Client{Timeout: 30 * time.Second, Transport: transport}, Now: time.Now}, nil
}

// BundleID is the app the pushes are for.
func (a *APNs) BundleID() string { return a.bundleID }

// AppleWake is one push to an iPhone: which of its tokens, what kind of push Apple is told it is, and the payload.
type AppleWake struct {
	Token   string
	Sandbox bool
	// "alert", "background", "voip" or "pushtotalk" (apns-push-type).
	PushType string
	// Appended to the bundle id for apns-topic: ".voip" for VoIP pushes, ".voip-ptt" for PushToTalk's, "" otherwise.
	TopicSuffix string
	// 10: at once; 5: when it suits the phone (Apple wants 5 for background pushes).
	Priority int
	// How long Apple keeps the push for a phone that is off; 0: deliver now or never.
	TTL time.Duration
	// Pushes with the same id replace each other on the phone (apns-collapse-id); "" for none.
	CollapseID string
	Payload    map[string]any
}

// SendApple sends one push.
func (a *APNs) SendApple(ctx context.Context, m AppleWake) error {
	jwt, err := a.providerToken()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(m.Payload)
	base := a.endpoint
	if m.Sandbox {
		base = a.sandbox
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+m.Token, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-push-type", m.PushType)
	req.Header.Set("apns-topic", a.bundleID+m.TopicSuffix)
	req.Header.Set("apns-priority", strconv.Itoa(m.Priority))
	expiration := "0"
	if m.TTL > 0 {
		expiration = strconv.FormatInt(a.Now().Add(m.TTL).Unix(), 10)
	}
	req.Header.Set("apns-expiration", expiration)
	if m.CollapseID != "" {
		req.Header.Set("apns-collapse-id", m.CollapseID)
	}
	req.Header.Set("content-type", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return RetryError{err}
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var reason struct {
		Reason string `json:"reason"`
	}
	json.Unmarshal(answer, &reason)
	switch {
	case resp.StatusCode == http.StatusGone || reason.Reason == "BadDeviceToken" || reason.Reason == "DeviceTokenNotForTopic" ||
		reason.Reason == "Unregistered":
		return fmt.Errorf("%w (APNs %d %s)", ErrUnregistered, resp.StatusCode, reason.Reason)
	case reason.Reason == "ExpiredProviderToken" || reason.Reason == "InvalidProviderToken":
		// Sign again next time. An invalid one stays invalid (a wrong key id or team id), but the retry says so.
		a.mu.Lock()
		a.token = ""
		a.mu.Unlock()
		return RetryError{fmt.Errorf("APNs: %d %s", resp.StatusCode, reason.Reason)}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return RetryError{fmt.Errorf("APNs: %d %s", resp.StatusCode, reason.Reason)}
	}
	return fmt.Errorf("APNs: %d %s", resp.StatusCode, reason.Reason)
}

// providerToken is the JWT Apple takes as the bearer token: the team, signed ES256 by the key, kept 40 minutes.
func (a *APNs) providerToken() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	if a.token != "" && now.Sub(a.signed) < appleTokenLife {
		return a.token, nil
	}
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": a.teamID, "iat": now.Unix()})
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	// JWS wants r and s as two 32-byte numbers side by side, not ASN.1.
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	a.token, a.signed = signing+"."+enc.EncodeToString(signature), now
	return a.token, nil
}
