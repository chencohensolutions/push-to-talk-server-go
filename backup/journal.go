package backup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
)

// The Journal server's API for a Talk server (journal-server-go, docs/talk.md), as this server uses it.

var (
	// errUnreachable: the Journal server answers at none of its addresses.
	errUnreachable = errors.New("the Journal server can't be reached")
	// errRefused: it no longer takes this server's certificate: the user disconnected Talk in Journal.
	errRefused = errors.New("the Journal server refused: disconnected there")
	// errTrouble: it answered that it couldn't, for now.
	errTrouble = errors.New("the Journal server had a problem")
)

// answerError is an answer that says no.
type answerError struct {
	status        int
	code, message string
}

func (e *answerError) Error() string {
	return fmt.Sprintf("the Journal server answered %d %s %s", e.status, e.code, e.message)
}

// The error codes a Journal server answers.
const (
	codeInvalidCode = "INVALID_CODE"
	codeRateLimited = "RATE_LIMITED"
)

// whereabouts is how to find a Journal server again (its peers.Discovery).
type whereabouts struct {
	Addresses []string `json:"addresses"`
	Key       string   `json:"key,omitempty"`
}

type enrolled struct {
	Owner       string       `json:"owner"`
	Certificate []byte       `json:"certificate"` // DER
	ExpiresAt   time.Time    `json:"expiresAt"`
	Discovery   *whereabouts `json:"discovery,omitempty"`
}

type journalStatus struct {
	Owner     string       `json:"owner"`
	ExpiresAt time.Time    `json:"expiresAt"`
	Discovery *whereabouts `json:"discovery,omitempty"`
}

// File is what a Journal is told of a file (journal-server-go, media.TalkFile). What the phone says of it is passed on
// as it is; Sha256 and Size are this server's own reading.
type File struct {
	Sha256     string     `json:"sha256"`
	Size       int64      `json:"size"`
	FileName   string     `json:"fileName"`
	MimeType   string     `json:"mimeType"`
	Kind       string     `json:"kind"` // photo, video or audio
	TakenAt    *time.Time `json:"takenAt,omitempty"`
	Width      *int       `json:"width,omitempty"`
	Height     *int       `json:"height,omitempty"`
	DurationMs *int64     `json:"durationMs,omitempty"`
	PreviewOf  *Original  `json:"previewOf,omitempty"`
	Message    Message    `json:"message"`
}

// Original is the file a preview was made from.
type Original struct {
	Sha256   string `json:"sha256"`
	Size     int64  `json:"size,omitempty"`
	FileName string `json:"fileName,omitempty"`
}

// Message is the message a file was in.
type Message struct {
	ID       string    `json:"id"`
	Item     int       `json:"item,omitempty"`
	Chat     string    `json:"chat"`
	ChatName string    `json:"chatName,omitempty"`
	From     string    `json:"from"`
	FromName string    `json:"fromName,omitempty"`
	Mine     bool      `json:"mine,omitempty"`
	SentAt   time.Time `json:"sentAt"`
	Caption  string    `json:"caption,omitempty"`
}

type started struct {
	Kept      bool   `json:"kept"`
	Offset    int64  `json:"offset"`
	ChunkSize int64  `json:"chunkSize"`
	Rejected  string `json:"rejected"`
}

// journal is one Journal server, reached with one certificate.
type journal struct {
	fingerprint string
	client      *http.Client
	transport   *http.Transport
	// lookup asks the DHT where it is now; nil: it isn't there.
	lookup func(ctx context.Context) ([]string, error)
	// anyAddress lets it be on this computer (tests).
	anyAddress bool

	mu        sync.Mutex
	addresses []string // host:port, the one that last worked first
	lookedUp  time.Time
}

// lookupEvery is how often the DHT is asked for a Journal that doesn't answer.
const lookupEvery = 10 * time.Minute

// newJournal reaches the server whose key has fingerprint at addresses, showing cert (nil: none, to enroll).
func newJournal(fingerprint string, addresses []string, cert *tls.Certificate) *journal {
	j := &journal{fingerprint: fingerprint, addresses: slices.Clone(addresses)}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		// The Journal's certificate is signed by its own authority, which this server doesn't know: the pinned key is
		// what is trusted, checked below.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || discovery.Fingerprint(cs.PeerCertificates[0]) != fingerprint {
				return errors.New("another server answers there")
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if cert == nil {
				return &tls.Certificate{}, nil
			}
			return cert, nil
		},
	}
	j.transport = &http.Transport{
		DialTLSContext:    func(ctx context.Context, _, _ string) (net.Conn, error) { return j.dial(ctx, config) },
		ForceAttemptHTTP2: true, IdleConnTimeout: 2 * time.Minute,
		// The last piece of a big video is answered once Journal has checked and placed the whole file.
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	j.client = &http.Client{Transport: j.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return j
}

func (j *journal) close() { j.transport.CloseIdleConnections() }

func (j *journal) known() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.addresses)
}

// learn puts addresses (host:port) before those known.
func (j *journal) learn(addresses []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var next []string
	for _, a := range append(slices.Clone(addresses), j.addresses...) {
		if !slices.Contains(next, a) && len(next) < maxAddresses {
			next = append(next, a)
		}
	}
	j.addresses = next
}

// dial connects to the first address where the pinned server answers, and then where the DHT says it is.
func (j *journal) dial(ctx context.Context, config *tls.Config) (net.Conn, error) {
	conn, err := j.dialAny(ctx, config, j.known())
	if err == nil {
		return conn, nil
	}
	j.mu.Lock()
	ask := j.lookup != nil && time.Since(j.lookedUp) > lookupEvery
	if ask {
		j.lookedUp = time.Now()
	}
	j.mu.Unlock()
	if !ask {
		return nil, err
	}
	found, lookupErr := j.lookup(ctx)
	if lookupErr != nil || len(found) == 0 {
		return nil, err
	}
	return j.dialAny(ctx, config, found[:min(len(found), maxAddresses)])
}

func (j *journal) dialAny(ctx context.Context, config *tls.Config, addresses []string) (net.Conn, error) {
	err := errors.New("no address is known")
	for _, address := range addresses {
		var conn *tls.Conn
		if conn, err = j.dialOne(ctx, config, address); err == nil {
			j.learn([]string{address})
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

func (j *journal) dialOne(ctx context.Context, config *tls.Config, address string) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second,
		// Asked once a name is looked up, so a name that leads to this computer is refused too.
		Control: func(_, resolved string, _ syscall.RawConn) error {
			if !j.anyAddress && !dialable(resolved) {
				return errors.New("not an address a Journal may have")
			}
			return nil
		}}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// do sends one request to the API and answers the response when its status is in ok.
func (j *journal) do(ctx context.Context, method, path string, body io.Reader, headers map[string]string, ok ...int) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://journal/talk/"+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if n, err := strconv.ParseInt(headers["Content-Length"], 10, 64); err == nil {
		req.ContentLength = n
	}
	resp, err := j.client.Do(req)
	if err != nil {
		// A file that doesn't open is no fault of the Journal's (its reader is the request's body).
		if errors.Is(err, errNotOpened) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	if slices.Contains(ok, resp.StatusCode) {
		return resp, nil
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	answer := &answerError{status: resp.StatusCode}
	var said struct{ Error, Message string }
	if json.Unmarshal(data, &said) == nil {
		answer.code, answer.message = said.Error, said.Message
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("%w (%w)", errRefused, answer)
	case resp.StatusCode >= 500:
		return nil, fmt.Errorf("%w (%w)", errTrouble, answer)
	}
	return nil, answer
}

// ask is do for small JSON questions and answers.
func (j *journal) ask(ctx context.Context, method, path string, question, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var body io.Reader
	if question != nil {
		data, err := json.Marshal(question)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	resp, err := j.do(ctx, method, path, body, nil, http.StatusOK, http.StatusNoContent)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if answer == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(answer); err != nil {
		return fmt.Errorf("%w: %w", errTrouble, err)
	}
	return nil
}

func (j *journal) enroll(ctx context.Context, code, name string, csr []byte) (enrolled, error) {
	var e enrolled
	err := j.ask(ctx, http.MethodPost, "enroll", map[string]any{"code": code, "csr": csr, "name": name}, &e)
	return e, err
}

func (j *journal) renew(ctx context.Context, csr []byte) (enrolled, error) {
	var e enrolled
	err := j.ask(ctx, http.MethodPost, "renew", map[string]any{"csr": csr}, &e)
	return e, err
}

func (j *journal) status(ctx context.Context) (journalStatus, error) {
	var s journalStatus
	err := j.ask(ctx, http.MethodGet, "status", nil, &s)
	return s, err
}

func (j *journal) disconnect(ctx context.Context) error {
	return j.ask(ctx, http.MethodDelete, "link", nil, nil)
}

func (j *journal) start(ctx context.Context, f File) (started, error) {
	var s started
	err := j.ask(ctx, http.MethodPost, "files", f, &s)
	return s, err
}

// piece sends length bytes of f from offset. It answers whether the Journal keeps the file now, and how much it has.
func (j *journal) piece(ctx context.Context, f File, body io.Reader, offset, length int64) (kept bool, next int64, err error) {
	resp, err := j.do(ctx, http.MethodPut, "files/"+f.Sha256, io.LimitReader(body, length), map[string]string{
		"Content-Range":  fmt.Sprintf("bytes %d-%d/%d", offset, offset+length-1, f.Size),
		"Content-Length": strconv.FormatInt(length, 10),
	}, http.StatusOK, http.StatusCreated)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	next, err = strconv.ParseInt(resp.Header.Get("Upload-Offset"), 10, 64)
	if err != nil {
		return false, 0, fmt.Errorf("%w: no Upload-Offset", errTrouble)
	}
	return resp.StatusCode == http.StatusCreated, next, nil
}

// newKey is a key for a certificate, and its request (DER).
func newKey() (keyPEM string, csr []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "talk"}}, key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), csr, err
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
