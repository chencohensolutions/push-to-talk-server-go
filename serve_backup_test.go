package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/chencohensolutions/push-to-talk-server-go/backup"
	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
	pb "github.com/chencohensolutions/push-to-talk-server-go/proto/pttv1"
	"github.com/chencohensolutions/push-to-talk-server-go/relay"
)

// fakeJournal answers as a Journal server does (journal-server-go, docs/talk.md) on loopback, keeping what comes in
// memory.
type fakeJournal struct {
	*httptest.Server
	key  *ecdsa.PrivateKey
	leaf *x509.Certificate

	mu       sync.Mutex
	codes    map[string]string // code: owner
	valid    map[string]string // certificate serial: owner
	files    map[string][]byte
	told     []backup.File
	partial  map[string][]byte
	sizes    map[string]int64
	serial   int64
	full     bool
	broken   bool
	life     time.Duration
	left     int
	renewals int
}

func newFakeJournal(t *testing.T) *fakeJournal {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "journal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	j := &fakeJournal{key: key, leaf: leaf, codes: map[string]string{}, valid: map[string]string{}, files: map[string][]byte{},
		partial: map[string][]byte{}, sizes: map[string]int64{}, serial: 100, life: 365 * 24 * time.Hour}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /talk/enroll", j.enroll)
	mux.HandleFunc("/talk/", j.serve)
	j.Server = httptest.NewUnstartedServer(mux)
	j.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth: tls.RequestClientCert, NextProtos: []string{"h2", "http/1.1"}}
	j.StartTLS()
	t.Cleanup(j.Close)
	return j
}

// link is one the Journal app would show.
func (j *fakeJournal) link(owner string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	code := fmt.Sprintf("CODE%04d", len(j.codes))
	j.codes[code] = owner
	return "ptt://journal?" + url.Values{"code": {code}, "id": {discovery.FormatID(discovery.Fingerprint(j.leaf))},
		"address": {"https://127.0.0.1:1", j.URL}, "user": {owner}}.Encode()
}

func (j *fakeJournal) issue(w http.ResponseWriter, csrDER []byte, owner string) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, `{"error":"INVALID_CSR"}`, http.StatusBadRequest)
		return
	}
	j.serial++
	expires := time.Now().Add(j.life)
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(j.serial),
		Subject: pkix.Name{CommonName: "talk"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expires}, j.leaf, csr.PublicKey, j.key)
	j.valid[strconv.FormatInt(j.serial, 10)] = owner
	json.NewEncoder(w).Encode(map[string]any{"owner": owner, "certificate": der, "expiresAt": expires,
		"discovery": map[string]any{"addresses": []string{j.URL}}})
}

func (j *fakeJournal) enroll(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var req struct {
		Code string
		CSR  []byte
	}
	json.NewDecoder(r.Body).Decode(&req)
	owner, ok := j.codes[req.Code]
	if !ok || owner == "" {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"INVALID_CODE","message":"wrong"}`)
		return
	}
	j.codes[req.Code] = ""
	j.issue(w, req.CSR, owner)
}

func (j *fakeJournal) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	j.mu.Lock()
	defer j.mu.Unlock()
	owner := ""
	if len(r.TLS.PeerCertificates) > 0 {
		owner = j.valid[r.TLS.PeerCertificates[0].SerialNumber.String()]
	}
	if owner == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	sha := strings.TrimPrefix(r.URL.Path, "/talk/files/")
	switch {
	case j.broken:
		http.Error(w, "no", http.StatusInternalServerError)
	case r.URL.Path == "/talk/status":
		json.NewEncoder(w).Encode(map[string]any{"owner": owner, "expiresAt": time.Now()})
	case r.URL.Path == "/talk/renew":
		var req struct{ CSR []byte }
		json.Unmarshal(body, &req)
		j.life = 365 * 24 * time.Hour
		j.renewals++
		j.issue(w, req.CSR, owner)
	case r.URL.Path == "/talk/link":
		j.left++
		delete(j.valid, r.TLS.PeerCertificates[0].SerialNumber.String())
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost:
		var f backup.File
		json.Unmarshal(body, &f)
		if j.full {
			io.WriteString(w, `{"rejected":"NO_SPACE"}`)
			return
		}
		j.told = append(j.told, f)
		_, kept := j.files[f.Sha256]
		j.sizes[f.Sha256] = f.Size
		json.NewEncoder(w).Encode(map[string]any{"kept": kept, "offset": len(j.partial[f.Sha256]), "chunkSize": 50000})
	case r.Method == http.MethodPut:
		var start, end, total int64
		fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &start, &end, &total)
		if start != int64(len(j.partial[sha])) || end-start+1 != int64(len(body)) || total != j.sizes[sha] {
			http.Error(w, "wrong offset", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		j.partial[sha] = append(j.partial[sha], body...)
		w.Header().Set("Upload-Offset", strconv.Itoa(len(j.partial[sha])))
		if int64(len(j.partial[sha])) < total {
			return
		}
		if got := sha256.Sum256(j.partial[sha]); hex.EncodeToString(got[:]) != sha {
			http.Error(w, "wrong hash", http.StatusConflict)
			return
		}
		j.files[sha] = j.partial[sha]
		w.WriteHeader(http.StatusCreated)
	}
}

func (j *fakeJournal) has(plain []byte) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	sum := sha256.Sum256(plain)
	return bytes.Equal(j.files[hex.EncodeToString(sum[:])], plain) && len(plain) > 0
}

func (j *fakeJournal) set(change func()) {
	j.mu.Lock()
	defer j.mu.Unlock()
	change()
}

func gcmSeal(key, nonce []byte, aad string, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead.Seal(nil, nonce, plain, []byte(aad))
}

// sealedMedia is plain as a phone seals a shared picture's file.
func sealedMedia(key []byte, blob string, plain []byte) []byte {
	var out []byte
	for i := 0; ; i++ {
		n, last := min(len(plain), 64<<10), 0
		if n == len(plain) {
			last = 1
		}
		out = append(out, gcmSeal(key, binary.BigEndian.AppendUint64(make([]byte, 4), uint64(i)),
			fmt.Sprintf("talk media v1|%s|%d|%d", blob, i, last), plain[:n])...)
		if plain = plain[n:]; last == 1 {
			return out
		}
	}
}

const backupFields = `{ journal { owner serverId } paused waiting saved gone failed problem }`

type backupAnswer struct {
	Journal                      *struct{ Owner, ServerId string }
	Paused                       bool
	Waiting, Saved, Gone, Failed int
	Problem                      *string
}

func (e *testEnv) backupAsk(t *testing.T, p *phone, operation, field string, variables map[string]any) (backupAnswer, string) {
	t.Helper()
	r := e.graphql(t, p.client, operation, variables)
	var b backupAnswer
	json.Unmarshal(r.Data[field], &b)
	return b, errorCode(r)
}

func (e *testEnv) backupStatus(t *testing.T, p *phone) backupAnswer {
	t.Helper()
	b, code := e.backupAsk(t, p, `{ backup `+backupFields+` }`, "backup", nil)
	if code != "" {
		t.Fatalf("backup: %s", code)
	}
	return b
}

func (e *testEnv) connectJournal(t *testing.T, p *phone, link string) (backupAnswer, string) {
	t.Helper()
	return e.backupAsk(t, p, `mutation($l: String!) { connectJournal(link: $l) `+backupFields+` }`, "connectJournal", map[string]any{"l": link})
}

// backUp asks for one file, and answers its state or the error's code.
func (e *testEnv) backUp(t *testing.T, p *phone, file map[string]any) string {
	t.Helper()
	r := e.graphql(t, p.client, `mutation($f: [BackupFileInput!]!) { backUpFiles(files: $f) { id state } }`,
		map[string]any{"f": []any{file}})
	var states []struct{ ID, State string }
	json.Unmarshal(r.Data["backUpFiles"], &states)
	if len(states) != 1 {
		return errorCode(r)
	}
	if want := file["message"].(map[string]any)["id"].(string) + "/" + file["blob"].(string); states[0].ID != want {
		t.Fatalf("answered about %s, not %s", states[0].ID, want)
	}
	return states[0].State
}

func pictureFile(blob string, key []byte) map[string]any {
	return map[string]any{"blob": blob, "part": "MEDIA", "key": b64(key), "fileName": "20261103_120000.jxl", "mimeType": "image/jxl",
		"kind": "PHOTO", "width": 1080, "height": 1440, "takenAt": "2026-11-03T10:00:00Z",
		"previewOf": map[string]any{"sha256": strings.Repeat("ab", 32), "size": 5123456, "fileName": "20261103_120000.jpg"},
		"message": map[string]any{"id": "m-" + blob[:4], "item": 0, "chat": "dana", "chatName": "Dana", "from": "hen", "fromName": "Hen",
			"mine": true, "sentAt": "2026-12-25T20:00:00Z", "caption": "look"}}
}

// backingUp is an env whose backup runs, with hen and dana paired and eli no contact.
func backingUp(t *testing.T) (env *testEnv, hen, dana, eli *phone) {
	t.Helper()
	env = newTestEnv(t)
	hen, dana, eli = pairedForMedia(t, env)
	env.backup.AnyAddress = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { env.backup.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return
}

// upload puts plain on the server as hen's file for dana, and answers its blob and key.
func upload(t *testing.T, env *testEnv, from *phone, to string, plain []byte) (string, []byte) {
	t.Helper()
	blob, key := burstID(), randomBytes(32)
	sealed := sealedMedia(key, blob, plain)
	resp, _ := env.blobRequest(t, from, http.MethodPut, blob+"?peer="+to+"&keep=media",
		map[string]string{relay.HeaderTotal: strconv.Itoa(len(sealed))}, sealed)
	if resp.StatusCode != 200 {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	return blob, key
}

func TestAnAccountIsBackedUpIntoJournal(t *testing.T) {
	env, hen, dana, eli := backingUp(t)
	journal := newFakeJournal(t)
	if b := env.backupStatus(t, hen); b.Journal != nil {
		t.Fatalf("connected before anyone did: %+v", b)
	}
	picture := randomBytes(200_000)
	blob, key := upload(t, env, hen, "dana", picture)
	if state := env.backUp(t, hen, pictureFile(blob, key)); state != "NO_JOURNAL" {
		t.Fatalf("without a Journal: %s", state)
	}

	b, code := env.connectJournal(t, hen, journal.link("Hen-J"))
	if code != "" || b.Journal == nil || b.Journal.Owner != "Hen-J" || b.Journal.ServerId != discovery.FormatID(discovery.Fingerprint(journal.leaf)) {
		t.Fatalf("connecting: %+v %s", b, code)
	}
	if state := env.backUp(t, hen, pictureFile(blob, key)); state != "WAITING" {
		t.Fatalf("a picture: %s", state)
	}
	waitFor(t, func() bool { return env.backupStatus(t, hen).Saved == 1 })
	if !journal.has(picture) {
		t.Fatal("Journal doesn't have the picture as it was")
	}
	told := journal.told[0]
	if told.FileName != "20261103_120000.jxl" || told.Kind != "photo" || told.PreviewOf.Size != 5123456 || told.Message.Caption != "look" ||
		told.Message.ChatName != "Dana" || !told.Message.Mine || *told.Width != 1080 || told.TakenAt == nil {
		t.Fatalf("what Journal was told: %+v", told)
	}
	// Asked again, nothing is sent twice.
	if state := env.backUp(t, hen, pictureFile(blob, key)); state != "SAVED" {
		t.Fatalf("asked again: %s", state)
	}

	// dana's backup is her own: hers isn't connected, and hen's says nothing of it.
	if state := env.backUp(t, dana, pictureFile(blob, key)); state != "NO_JOURNAL" {
		t.Fatalf("dana without a Journal: %s", state)
	}
	// Nobody backs up what they can't read, even with its key.
	if _, code := env.connectJournal(t, eli, journal.link("eli")); code != "" {
		t.Fatal(code)
	}
	if state := env.backUp(t, eli, pictureFile(blob, key)); state != "GONE" {
		t.Fatalf("eli and a picture that isn't theirs: %s", state)
	}

	// Nothing that opens a file is left in the database or its log, with the server running.
	waitFor(t, func() bool {
		data, _ := os.ReadFile(env.config.DatabaseFile)
		wal, _ := os.ReadFile(env.config.DatabaseFile + "-wal")
		return !bytes.Contains(append(data, wal...), key)
	})
}

func TestAVoiceMessageIsBackedUp(t *testing.T) {
	env, hen, dana, _ := backingUp(t)
	journal := newFakeJournal(t)
	env.connectJournal(t, dana, journal.link("dana"))
	blob, key := burstID(), randomBytes(32)
	packet := []byte{0, 3, 0xf8, 0xff, 0xfe}
	record, _ := proto.Marshal(&pb.ClipSegment{Last: true, Ciphertext: gcmSeal(key, make([]byte, 12),
		"ptt clip v1|"+blob+"|0|1", bytes.Repeat(packet, 50))})
	sealed := append(binary.BigEndian.AppendUint32(nil, uint32(len(record))), record...)
	env.blobRequest(t, hen, http.MethodPut, blob+"?peer=dana", map[string]string{relay.HeaderTotal: strconv.Itoa(len(sealed))}, sealed)
	file := map[string]any{"blob": blob, "part": "VOICE", "key": b64(key), "fileName": "Talk.opus", "mimeType": "audio/ogg", "kind": "AUDIO",
		"message": pictureFile(blob, key)["message"]}
	if state := env.backUp(t, dana, file); state != "WAITING" {
		t.Fatal(state)
	}
	waitFor(t, func() bool { return env.backupStatus(t, dana).Saved == 1 })
	told := journal.told[0]
	if got := journal.files[told.Sha256]; !bytes.HasPrefix(got, []byte("OggS")) || told.MimeType != "audio/ogg" || *told.DurationMs != 993 {
		t.Fatalf("%q… %+v", got[:4], told)
	}
}

// While Journal is away files wait, and are kept: from the sweep, from making room, and from their sender's delete,
// after which nobody can read them any more.
func TestFilesWaitForAJournalThatIsAway(t *testing.T) {
	env, hen, dana, _ := backingUp(t)
	journal := newFakeJournal(t)
	env.connectJournal(t, dana, journal.link("dana"))
	journal.set(func() { journal.broken = true })
	one, two := randomBytes(1000), randomBytes(2000)
	blobOne, keyOne := upload(t, env, hen, "dana", one)
	blobTwo, keyTwo := upload(t, env, hen, "dana", two)
	env.backUp(t, dana, pictureFile(blobOne, keyOne))
	env.backUp(t, dana, pictureFile(blobTwo, keyTwo))
	waitFor(t, func() bool { b := env.backupStatus(t, dana); return b.Waiting == 2 && b.Problem != nil })

	env.relay.Blobs.Expire(time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	env.relay.Blobs.MaxTotal = 1
	env.relay.Blobs.Expire(time.Time{}, time.Time{})
	if resp, _ := env.blobRequest(t, dana, http.MethodGet, blobOne, nil, nil); resp.StatusCode != 200 {
		t.Fatalf("a file that waits was swept: %d", resp.StatusCode)
	}
	if resp, _ := env.blobRequest(t, hen, http.MethodDelete, blobTwo, nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("deleting: %d", resp.StatusCode)
	}
	for _, p := range []*phone{hen, dana} {
		if resp, _ := env.blobRequest(t, p, http.MethodGet, blobTwo, nil, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s still reads a deleted file: %d", p.user, resp.StatusCode)
		}
	}

	journal.set(func() { journal.broken = false })
	env.backupAsk(t, dana, `mutation { pauseBackup(paused: true) `+backupFields+` }`, "pauseBackup", nil)
	env.backupAsk(t, dana, `mutation { pauseBackup(paused: false) `+backupFields+` }`, "pauseBackup", nil) // tries now, not in a minute
	waitFor(t, func() bool { b := env.backupStatus(t, dana); return b.Saved == 2 && b.Problem == nil })
	if !journal.has(one) || !journal.has(two) {
		t.Fatal("Journal lacks one")
	}
	waitFor(t, func() bool { _, ok := env.relay.Blobs.ForBackup(blobTwo); return !ok })
}

func TestWhatCannotBeBackedUp(t *testing.T) {
	env, hen, _, _ := backingUp(t)
	journal := newFakeJournal(t)
	env.connectJournal(t, hen, journal.link("hen"))
	blob, _ := upload(t, env, hen, "dana", randomBytes(100))
	if state := env.backUp(t, hen, pictureFile(blob, randomBytes(32))); state != "WAITING" {
		t.Fatal(state)
	}
	waitFor(t, func() bool { return env.backupStatus(t, hen).Failed == 1 })
	if state := env.backUp(t, hen, pictureFile(burstID(), randomBytes(32))); state != "GONE" {
		t.Fatalf("a file that isn't here: %s", state)
	}
	for what, change := range map[string]func(map[string]any){
		"a short key":   func(f map[string]any) { f["key"] = b64(randomBytes(16)) },
		"no name":       func(f map[string]any) { f["fileName"] = "" },
		"a bad blob":    func(f map[string]any) { f["blob"] = "../x" },
		"no chat":       func(f map[string]any) { f["message"].(map[string]any)["chat"] = "" },
		"a line break":  func(f map[string]any) { f["message"].(map[string]any)["chatName"] = "a\nb" },
		"a voice photo": func(f map[string]any) { f["part"] = "VOICE" },
	} {
		file := pictureFile(burstID(), randomBytes(32))
		change(file)
		if state := env.backUp(t, hen, file); state != "INVALID_FILE" {
			t.Errorf("%s: %s", what, state)
		}
	}
}

func TestConnectingAndDisconnectingAJournal(t *testing.T) {
	env, hen, _, _ := backingUp(t)
	journal, other := newFakeJournal(t), newFakeJournal(t)
	link := journal.link("hen")
	for bad, want := range map[string]string{
		"https://example.com":                    "INVALID_LINK",
		strings.Replace(link, "CODE", "NOPE", 1): "INVALID_CODE",
		// Another server answers at that address: its key isn't the link's.
		strings.ReplaceAll(link, url.QueryEscape(journal.URL), url.QueryEscape(other.URL)): "JOURNAL_UNREACHABLE",
	} {
		if _, code := env.connectJournal(t, hen, bad); code != want {
			t.Errorf("%s: %s, not %s", bad, code, want)
		}
	}
	env.backup.AnyAddress = false
	if _, code := env.connectJournal(t, hen, link); code != "JOURNAL_UNREACHABLE" {
		t.Fatalf("a link to this computer itself: %s", code)
	}
	env.backup.AnyAddress = true
	if _, code := env.connectJournal(t, hen, link); code != "" {
		t.Fatal(code)
	}
	if _, code := env.connectJournal(t, hen, link); code != "INVALID_CODE" {
		t.Fatalf("a used link: %s", code)
	}

	// Full: files wait and the phone is told why.
	journal.set(func() { journal.full = true })
	blob, key := upload(t, env, hen, "dana", randomBytes(100))
	env.backUp(t, hen, pictureFile(blob, key))
	waitFor(t, func() bool { b := env.backupStatus(t, hen); return b.Problem != nil && *b.Problem == "NO_SPACE" })

	// Another Journal takes its place: the first is told, and what waited for it isn't sent to the other by itself.
	if b, code := env.connectJournal(t, hen, other.link("hen")); code != "" || b.Waiting != 0 || b.Problem != nil {
		t.Fatalf("another Journal: %+v %s", b, code)
	}
	waitFor(t, func() bool { journal.mu.Lock(); defer journal.mu.Unlock(); return journal.left == 1 })
	if state := env.backUp(t, hen, pictureFile(blob, key)); state != "WAITING" {
		t.Fatal(state)
	}
	waitFor(t, func() bool { return env.backupStatus(t, hen).Saved == 1 })

	// Disconnected in Journal.
	other.set(func() { clear(other.valid) })
	blob, key = upload(t, env, hen, "dana", randomBytes(100))
	env.backUp(t, hen, pictureFile(blob, key))
	waitFor(t, func() bool { b := env.backupStatus(t, hen); return b.Problem != nil && *b.Problem == "DISCONNECTED" })
	// Connected again to the same one, what waited goes.
	if _, code := env.connectJournal(t, hen, other.link("hen")); code != "" {
		t.Fatal(code)
	}
	waitFor(t, func() bool { return env.backupStatus(t, hen).Saved == 2 })

	b, code := env.backupAsk(t, hen, `mutation { disconnectJournal `+backupFields+` }`, "disconnectJournal", nil)
	if code != "" || b.Journal != nil {
		t.Fatalf("disconnected: %+v %s", b, code)
	}
	waitFor(t, func() bool { other.mu.Lock(); defer other.mu.Unlock(); return other.left == 1 })
}

// A certificate in its last days is renewed, and the connection goes on with the new one.
func TestAJournalsCertificateIsRenewed(t *testing.T) {
	env, hen, _, _ := backingUp(t)
	journal := newFakeJournal(t)
	journal.set(func() { journal.life = 10 * 24 * time.Hour })
	env.connectJournal(t, hen, journal.link("hen"))
	// What is asked for while it is being renewed goes with the new one, without waiting for the next minute.
	first, firstKey := upload(t, env, hen, "dana", randomBytes(100))
	env.backUp(t, hen, pictureFile(first, firstKey))
	waitFor(t, func() bool { journal.mu.Lock(); defer journal.mu.Unlock(); return journal.renewals == 1 })
	journal.set(func() { delete(journal.valid, "101") })
	picture := randomBytes(100)
	blob, key := upload(t, env, hen, "dana", picture)
	env.backUp(t, hen, pictureFile(blob, key))
	waitFor(t, func() bool { return env.backupStatus(t, hen).Saved == 2 })
	if !journal.has(picture) || journal.renewals != 1 {
		t.Fatalf("renewed %d times", journal.renewals)
	}
}

// Removing a user forgets their Journal too.
func TestARemovedUsersBackupIsForgotten(t *testing.T) {
	env, hen, _, _ := backingUp(t)
	journal := newFakeJournal(t)
	env.connectJournal(t, hen, journal.link("hen"))
	if err := env.deleteUser("hen"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { journal.mu.Lock(); defer journal.mu.Unlock(); return journal.left == 1 })
	data, _ := os.ReadFile(env.config.JournalsFile)
	if strings.Contains(string(data), "PRIVATE KEY") {
		t.Fatal("the pass is still here")
	}
}
