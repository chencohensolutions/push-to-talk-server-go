// Package blobs keeps clips and attachments: files of ciphertext under the blobs folder (blob_dir), each beside a
// small JSON file that says who made it and for which conversation, so the server can tell who may read it. A clip
// grows while its burst lasts (one record per ClipSegment) and readers follow it until its last segment; a file
// (a voice message, an attachment, a shared picture's preview or original) is uploaded with PUT, resumably, and an
// open file grows while it is uploaded, readers following it. They are deleted blob_days after they were made; a
// shared original (Keep "media") media_days after it was made. The server never holds a key to them, but
// for a file on its way to a user's Journal (package backup). See
// docs/messaging.md, "Talk" and "Blobs".
package blobs

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
)

const (
	// DefaultMaxFileBytes is the largest file a device may upload (max_blob_mb): a shared video's original can be
	// gigabytes (2026-11-28, hen: share videos; it was 100 MB before).
	DefaultMaxFileBytes = 20 << 30
	// KeepMedia marks a shared original (PUT ?keep=media): kept media_days (2026-11-28, hen: 30) after it was
	// made, so whoever asks again, or the others in a group, get it without waking the sender's phone.
	KeepMedia = "media"
	// DefaultMinFreeBytes is the space a file upload must leave free on the blobs folder's disk (min_free_gb):
	// originals are kept 30 days and a video can be gigabytes, so the server's disk mustn't fill up (2026-11-28, hen).
	DefaultMinFreeBytes = 10 << 30
	// staleUpload is how long an incomplete file may go without a byte before the sweep deletes it.
	staleUpload = 48 * time.Hour
	// MaxClipBytes bounds one clip: 60 seconds of 24 kbit/s Opus is about 180 KB; with push-to-video, 60 seconds of
	// 1 Mbit/s video is about 7.5 MB.
	MaxClipBytes = 8 << 20
	// MaxTrackBytes bounds one recorded track of a call: 4 hours of 1 Mbit/s video is about 1.8 GB.
	MaxTrackBytes = 2 << 30
)

// Kind is what a blob holds.
type Kind string

const (
	// Clip: the records of a talk burst, made by the server from ClipSegments.
	Clip Kind = "clip"
	// File: bytes a device uploaded as they are.
	File Kind = "file"
	// Track: one participant's audio or video in a saved call, as the server's recorder received it from LiveKit
	// (still encrypted end to end with the call's key): records of a timestamp, flags and one frame (package recorder).
	Track Kind = "track"
	// TalkBuffer: one push kept for the members who weren't in its talk room (package recorder, "Talk buffer"), in
	// a Track's record format; Readers may read it, and it goes once they all have (or after the buffer's hours).
	TalkBuffer Kind = "talk_buffer"
)

// TrackInfo is what a Track blob holds: whose stream, which, and when it began.
type TrackInfo struct {
	// The call's id, and the participant's LiveKit identity ("user.device").
	Call     string `json:"call"`
	Identity string `json:"identity"`
	// "audio" or "video", and the codec's MIME type (video/VP8, audio/opus).
	Media string `json:"media"`
	Codec string `json:"codec"`
	// When its first frame arrived; each record's timestamp counts from the recording's start (Recording).
	Started   time.Time `json:"started_at"`
	Recording time.Time `json:"recording_started_at"`
}

// Meta is what the server knows of a blob.
type Meta struct {
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	Owner string `json:"owner"` // the user who made it
	// The conversation: the other user of a one-to-one conversation, or a group's id.
	Peer  string `json:"peer,omitempty"`
	Group string `json:"group,omitempty"`
	// More conversations its maker shared it to (2026-11-28, hen: "share images between groups without doubling the
	// storage"): the same sealed file, readable in each.
	Shares []Conversation `json:"shares,omitempty"`
	// For a file: its whole size, given when the upload began. For a clip, or an open file: 0.
	Total int64 `json:"total,omitempty"`
	// An open file (2026-11-28): uploaded while it is being made (a video's preview as the phone encodes it), so its
	// size isn't known up front; the PUT with Blob-Last completes it, and readers may follow it until then.
	Open bool `json:"open,omitempty"`
	// A film sent while it is filmed (PUT ?live=true; 2026-12-22, hen: "Film live"): any beginning of it can be watched,
	// so when its phone never comes back to end it, what arrived is kept as the whole film (Expire), not deleted.
	Live bool `json:"live,omitempty"`
	// "media" for a shared original (KeepMedia).
	Keep string `json:"keep,omitempty"`
	// The only copy (2026-11-30, hen: media kept on the server, managed from the phone): its maker's phone kept no
	// copy of its own (an item shared into Talk that Talk can't read again later), so making room never deletes it;
	// only its maker does (DELETE, or the phone's Storage › On the server).
	Only bool `json:"only,omitempty"`
	// When it was last fetched (a GET; noted at most hourly): media_total_gb lets the one fetched longest ago go first.
	ReadAt time.Time `json:"read_at,omitempty"`
	// When its last bytes arrived (a file): an upload left unfinished is deleted staleUpload after it.
	Modified time.Time `json:"modified_at,omitempty"`
	Size     int64     `json:"size"`
	Complete bool      `json:"complete"`
	Created  time.Time `json:"created_at"`
	// For a Track: the stream it holds. For a TalkBuffer too (Call is the talk room).
	Track *TrackInfo `json:"track,omitempty"`
	// For a TalkBuffer: the users it was kept for, and those who have read it to its end.
	Readers []string `json:"readers,omitempty"`
	Read    []string `json:"read,omitempty"`
	// For a TalkBuffer: the push's burst id (the talker's floor when it was kept), so a reader told later (its device
	// away then) can match it with the push's "clip start" message.
	Burst string `json:"burst,omitempty"`
	// Its maker deleted it, or no conversation is left, while a member's backup still waited for it (SetHeld): nobody
	// can read it any more, and it goes once the backup has it (package backup).
	Dropped bool `json:"dropped,omitempty"`

	writing bool // an upload is going on
}

// Conversation is a one-to-one conversation (the other user) or a group.
type Conversation struct {
	Peer  string `json:"peer,omitempty"`
	Group string `json:"group,omitempty"`
}

// Conversations are every conversation m is readable in: the one it was made for, then those it was shared to.
func (m Meta) Conversations() []Conversation {
	out := make([]Conversation, 0, 1+len(m.Shares))
	if m.Peer != "" || m.Group != "" {
		out = append(out, Conversation{Peer: m.Peer, Group: m.Group})
	}
	return append(out, m.Shares...)
}

// MaxShares is how many conversations a file may be readable in.
const MaxShares = 64

var (
	ErrExists   = errors.New("a blob with this id exists")
	ErrNotFound = errors.New("no such blob")
	ErrBadID    = errors.New("a blob id is 32 hex digits")
	ErrTooLarge = errors.New("too large")
	ErrComplete = errors.New("the blob is complete")
	ErrOffset   = errors.New("the upload doesn't continue where the blob ends")
	ErrBusy     = errors.New("another upload of this blob is going on")
	ErrFull     = errors.New("the server's disk is too full")
)

// Store is the blobs folder.
type Store struct {
	dir string
	now func() time.Time
	// MaxFile is the largest file (max_blob_mb; DefaultMaxFileBytes). MinFree is the space a file upload must leave
	// free on the disk (min_free_gb; DefaultMinFreeBytes); 0 doesn't check. Free answers the space left (the disk's,
	// or a test's).
	MaxFile int64
	MinFree int64
	// MaxTotal bounds everything in the blobs folder (media_total_gb, bytes; 0: no bound; 2026-11-28, hen: "limit the
	// whole server cache data to 1tb"): a new file that wouldn't fit makes room by deleting the oldest files first
	// (never a saved call's tracks or a talk buffer, nor one being uploaded); the hourly sweep keeps to it too.
	MaxTotal int64
	Free     func() int64

	mu    sync.Mutex
	metas map[string]*Meta
	// held are the files a user's backup waits for (SetHeld).
	held map[string]bool
	// grew is closed and replaced whenever a blob grows or completes, waking readers that follow it.
	grew map[string]chan struct{}
}

// ValidID says whether id is 32 lowercase hex digits.
func ValidID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// Open reads the blobs folder at dir, making it when missing.
func Open(dir string, now func() time.Time) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, now: now, MaxFile: DefaultMaxFileBytes, MinFree: DefaultMinFreeBytes, metas: map[string]*Meta{}, grew: map[string]chan struct{}{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !ValidID(id) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		var m Meta
		if err != nil || json.Unmarshal(data, &m) != nil || m.ID != id {
			continue
		}
		if info, err := os.Stat(s.dataPath(id)); err == nil {
			m.Size = info.Size() // what is on disk wins over the last saved size
			if m.Kind == File && !m.Complete {
				m.Modified = info.ModTime().UTC()
			}
		}
		s.metas[id] = &m
	}
	s.Free = func() int64 { return freeBytes(dir) }
	return s, nil
}

// roomFor says whether n more bytes leave MinFree on the disk (true when the disk can't be read).
func (s *Store) roomFor(n int64) bool {
	if s.MinFree <= 0 || s.Free == nil {
		return true
	}
	free := s.Free()
	return free < 0 || free-n >= s.MinFree
}

// Root is the blobs folder.
func (s *Store) Root() string { return s.dir }

func (s *Store) dataPath(id string) string { return filepath.Join(s.dir, id+".blob") }
func (s *Store) metaPath(id string) string { return filepath.Join(s.dir, id+".json") }

func (s *Store) saveMeta(m *Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return auth.WriteAtomic(s.metaPath(m.ID), append(data, '\n'), 0o600)
}

// Create starts an empty blob.
func (s *Store) Create(m Meta) error {
	if !ValidID(m.ID) {
		return ErrBadID
	}
	if m.Kind == File && !m.Open && (m.Total <= 0 || m.Total > s.MaxFile) {
		return fmt.Errorf("%w: a file is 1 byte to %d MB", ErrTooLarge, s.MaxFile>>20)
	}
	if m.Open {
		m.Total = 0
	}
	if m.Kind == File && !s.roomFor(m.Total) {
		return ErrFull
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.metas[m.ID]; ok {
		return ErrExists
	}
	if m.Kind == File && !s.makeRoom(m.Total) {
		return ErrFull
	}
	m.Size, m.Complete, m.Created = 0, false, s.now().UTC()
	m.Modified = m.Created
	f, err := os.OpenFile(s.dataPath(m.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := s.saveMeta(&m); err != nil {
		os.Remove(s.dataPath(m.ID))
		return err
	}
	s.metas[m.ID] = &m
	return nil
}

// SetOnly marks file id as the only copy (Meta.Only).
func (s *Store) SetOnly(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.known(id)
	if !ok || m.Kind != File {
		return ErrNotFound
	}
	if m.Only {
		return nil
	}
	m.Only = true
	return s.saveMeta(m)
}

// FilesOf are the files user made that are uploaded whole, the biggest first: what the phone's Storage › On the
// server lists.
func (s *Store) FilesOf(user string) []Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Meta
	for _, m := range s.metas {
		if m.Kind == File && m.Owner == user && m.Complete && !m.Dropped {
			out = append(out, *m)
		}
	}
	slices.SortFunc(out, func(a, b Meta) int {
		if a.Size != b.Size {
			return cmp.Compare(b.Size, a.Size)
		}
		return a.Created.Compare(b.Created)
	})
	return out
}

// Get is blob id's meta.
func (s *Store) Get(id string) (Meta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.known(id)
	if !ok {
		return Meta{}, false
	}
	return *m, true
}

// known is blob id for everyone but a backup: not one that was dropped. Called under mu.
func (s *Store) known(id string) (*Meta, bool) {
	m, ok := s.metas[id]
	if !ok || m.Dropped {
		return nil, false
	}
	return m, true
}

// SetHeld says which blobs users' backups wait for (package backup), in place of those said before. A complete one
// isn't deleted by time or to make room, and one its maker deletes is kept, unreadable, until it is held no more.
func (s *Store) SetHeld(ids map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = ids
	for id, m := range s.metas {
		if m.Dropped && !ids[id] {
			s.remove(id)
		}
	}
}

// ForBackup is blob id's meta also when it was dropped: only for the backup that holds it.
func (s *Store) ForBackup(id string) (Meta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[id]
	if !ok {
		return Meta{}, false
	}
	return *m, true
}

// drop removes blob id, or hides it while a backup holds it. Called under mu.
func (s *Store) drop(id string) {
	m, ok := s.metas[id]
	if !ok || !s.held[id] || !m.Complete {
		s.remove(id)
		return
	}
	m.Dropped, m.Peer, m.Group, m.Shares = true, "", "", nil
	if err := s.saveMeta(m); err != nil {
		log.Printf("Blob %s: deleted, and kept for a backup only until the server restarts: %v", id, err)
	}
}

func (s *Store) notify(id string) {
	if ch, ok := s.grew[id]; ok {
		close(ch)
		delete(s.grew, id)
	}
}

// Changed is a channel closed the next time blob id grows or completes.
func (s *Store) Changed(id string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.grew[id]
	if !ok {
		ch = make(chan struct{})
		s.grew[id] = ch
	}
	return ch
}

// AppendRecord adds one record to clip or track id: a 4-byte big-endian length, then the record. last completes it.
func (s *Store) AppendRecord(id string, record []byte, last bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[id]
	switch {
	case !ok:
		return ErrNotFound
	case m.Kind != Clip && m.Kind != Track && m.Kind != TalkBuffer:
		return fmt.Errorf("blob %s isn't a clip or a track", id)
	case m.Complete:
		return ErrComplete
	case m.Kind == Clip && m.Size+4+int64(len(record)) > MaxClipBytes,
		(m.Kind == Track || m.Kind == TalkBuffer) && m.Size+4+int64(len(record)) > MaxTrackBytes:
		return ErrTooLarge
	}
	f, err := os.OpenFile(s.dataPath(id), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	data := binary.BigEndian.AppendUint32(nil, uint32(len(record)))
	_, err = f.Write(append(data, record...))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	m.Size += int64(len(data) + len(record))
	if last {
		m.Complete = true
		if err := s.saveMeta(m); err != nil {
			return err
		}
	}
	s.notify(id)
	return nil
}

// OfCall is the Track blobs of call, oldest first.
func (s *Store) OfCall(call string) []Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Meta
	for _, m := range s.metas {
		if m.Kind == Track && m.Track != nil && m.Track.Call == call {
			out = append(out, *m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Track.Started.Equal(out[j].Track.Started) {
			return out[i].Track.Started.Before(out[j].Track.Started)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Finish completes clip or track id without a last record (its burst timed out or its talker dropped).
func (s *Store) Finish(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[id]
	if !ok {
		return ErrNotFound
	}
	if m.Complete {
		return nil
	}
	m.Complete = true
	s.notify(id)
	return s.saveMeta(m)
}

// Write adds the bytes of r to file id at offset, which must be where the file ends now (an upload that broke off
// continues from the size HEAD or GET answers). It answers the file's size after. A file with a Total is complete
// with its last byte; an open file when last is set (Blob-Last) and all of r has arrived.
func (s *Store) Write(id string, offset int64, r io.Reader, last bool) (int64, error) {
	s.mu.Lock()
	m, ok := s.known(id)
	if !ok {
		s.mu.Unlock()
		return 0, ErrNotFound
	}
	if m.Kind != File {
		s.mu.Unlock()
		return 0, fmt.Errorf("blob %s isn't a file", id)
	}
	if m.Complete {
		s.mu.Unlock()
		return m.Size, ErrComplete
	}
	if offset != m.Size {
		size := m.Size
		s.mu.Unlock()
		return size, ErrOffset
	}
	if m.writing {
		s.mu.Unlock()
		return 0, ErrBusy
	}
	if m.Open && !s.roomFor(0) {
		s.mu.Unlock()
		return m.Size, ErrFull
	}
	m.writing = true
	total, open := m.Total, m.Open
	if open {
		total = s.MaxFile
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		m.writing = false
		s.mu.Unlock()
	}()
	f, err := os.OpenFile(s.dataPath(id), os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, err := io.Copy(&offsetWriter{f: f, at: offset}, io.LimitReader(r, total-offset+1))
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset+n > total {
		f.Truncate(offset)
		return offset, ErrTooLarge
	}
	m.Size = offset + n
	m.Modified = s.now().UTC()
	if (!open && m.Size == total) || (open && last && err == nil) {
		m.Complete = true
		if open {
			m.Total = m.Size
		}
		if serr := s.saveMeta(m); err == nil {
			err = serr
		}
	}
	s.notify(id)
	return m.Size, err
}

type offsetWriter struct {
	f  *os.File
	at int64
}

func (w *offsetWriter) Write(p []byte) (int, error) {
	n, err := w.f.WriteAt(p, w.at)
	w.at += int64(n)
	return n, err
}

// OpenData opens blob id's bytes for reading.
func (s *Store) OpenData(id string) (*os.File, error) { return os.Open(s.dataPath(id)) }

// Delete removes blob id.
func (s *Store) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(id)
}

// Share makes file id readable in conversation c too, and starts its keeping time again (the new conversation gets
// it as long as a new upload would stay). Sharing it where it is already readable only starts the time again.
func (s *Store) Share(id string, c Conversation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.known(id)
	if !ok || m.Kind != File {
		return ErrNotFound
	}
	if !slices.Contains(m.Conversations(), c) {
		if len(m.Shares) >= MaxShares {
			return ErrTooLarge
		}
		m.Shares = append(m.Shares, c)
	}
	m.Created = s.now()
	return s.saveMeta(m)
}

// Unshare takes file id out of conversation c; the file is deleted when no conversation is left. Answers whether it
// is still kept.
func (s *Store) Unshare(id string, c Conversation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.known(id)
	if !ok {
		return false
	}
	left := slices.DeleteFunc(m.Conversations(), func(x Conversation) bool { return x == c })
	if len(left) == 0 {
		s.drop(id)
		return false
	}
	m.Peer, m.Group, m.Shares = left[0].Peer, left[0].Group, left[1:]
	if len(m.Shares) == 0 {
		m.Shares = nil
	}
	s.saveMeta(m)
	return true
}

// ForgetUser deletes what a removed user left on the server (2026-11-30, hen: deleting an account must really delete
// its encrypted data): every clip, voice message and shared file they made, their own streams in saved calls and in
// kept pushes (a Track or TalkBuffer whose LiveKit identity is "user.device"), and their place among a kept push's
// listeners (the push goes once nobody is left to hear it). Answers how many blobs were deleted. Others' files sent
// to them stay: they are the sender's, who can delete them.
func (s *Store) ForgetUser(user string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, m := range s.metas {
		own := m.Owner == user
		if (m.Kind == Track || m.Kind == TalkBuffer) && m.Track != nil {
			own = identityUser(m.Track.Identity) == user
		}
		if own {
			s.remove(id)
			n++
			continue
		}
		if m.Kind == TalkBuffer && slices.Contains(m.Readers, user) {
			m.Readers = slices.DeleteFunc(m.Readers, func(r string) bool { return r == user })
			m.Read = slices.DeleteFunc(m.Read, func(r string) bool { return r == user })
			if len(m.Readers) == 0 {
				s.remove(id)
				n++
				continue
			}
			s.saveMeta(m)
		}
	}
	return n
}

// identityUser is the user of a LiveKit identity "user.device" (user names may hold dots: the last one splits).
func identityUser(identity string) string {
	if i := strings.LastIndex(identity, "."); i > 0 {
		return identity[:i]
	}
	return identity
}

func (s *Store) remove(id string) {
	delete(s.metas, id)
	s.notify(id)
	os.Remove(s.dataPath(id))
	os.Remove(s.metaPath(id))
}

// Expire deletes the clips and attachments made before before, the shared media (Keep "media") made before
// mediaBefore (zero: never; 2026-11-28, hen: "keep forever everything"), and the files whose upload stopped staleUpload
// ago unfinished (a live film is ended there instead: Meta.Live), and answers how many. Not what a backup holds (SetHeld). A saved
// call's tracks are deleted on their own schedule (ExpireTracks), not here.
func (s *Store) Expire(before, mediaBefore time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	stale := s.now().Add(-staleUpload)
	n := 0
	for id, m := range s.metas {
		if m.Kind == Track || m.Kind == TalkBuffer || m.writing || (s.held[id] && m.Complete) {
			continue
		}
		cutoff := before
		if m.Only {
			cutoff = time.Time{}
		} else if m.Keep == KeepMedia {
			// A zero mediaBefore: shared media is kept until MaxTotal needs its room.
			cutoff = mediaBefore
		}
		left := m.Kind == File && !m.Complete && !m.Modified.IsZero() && m.Modified.Before(stale)
		if left && m.Live && m.Size > 0 {
			m.Complete, m.Total, left = true, m.Size, false
			s.notify(id)
			if err := s.saveMeta(m); err != nil {
				log.Printf("Blob %s: a live film left unfinished couldn't be ended: %v", id, err)
			}
		}
		gone := m.Created.Before(cutoff) || left
		if gone {
			s.remove(id)
			n++
		}
	}
	before0 := len(s.metas)
	s.makeRoom(0)
	return n + before0 - len(s.metas)
}

// SetClock changes the store's clock (tests that sweep days ahead).
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// makeRoom deletes the oldest files until n more bytes fit MaxTotal, and says whether they do. Called under mu.
func (s *Store) makeRoom(n int64) bool {
	if s.MaxTotal <= 0 {
		return true
	}
	var total, kept int64
	var evictable []*Meta
	for _, m := range s.metas {
		total += m.Size
		if m.Kind == File && !m.writing && !m.Only && !(s.held[m.ID] && m.Complete) {
			evictable = append(evictable, m)
		} else {
			kept += m.Size
		}
	}
	if total+n <= s.MaxTotal {
		return true
	}
	// More than all that could go: nothing is deleted for it.
	if kept+n > s.MaxTotal {
		return false
	}
	// The one fetched longest ago goes first (2026-11-28, hen: "media will get deleted by the oldest fetch request").
	sort.Slice(evictable, func(i, j int) bool { return evictable[i].lastUse().Before(evictable[j].lastUse()) })
	for _, m := range evictable {
		if total+n <= s.MaxTotal {
			break
		}
		total -= m.Size
		s.remove(m.ID)
	}
	return total+n <= s.MaxTotal
}

// lastUse is when m was last fetched, or made when it never was.
func (m *Meta) lastUse() time.Time {
	if m.ReadAt.After(m.Created) {
		return m.ReadAt
	}
	return m.Created
}

// Fetched notes that file id was read now (GET), for MaxTotal's order; written at most hourly per file.
func (s *Store) Fetched(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.known(id)
	if !ok || m.Kind != File {
		return
	}
	now := s.now().UTC()
	if now.Sub(m.ReadAt) < time.Hour {
		return
	}
	m.ReadAt = now
	s.saveMeta(m)
}

// ExpireOrphans deletes the data files that have no meta (no .json beside them, so no blob the store knows) and
// were last written before before, and answers how many. They are left when a delete took the meta but not the
// data (on Windows a file a reader still has open can't be removed) or a server stopped mid-write; nothing reads
// them and Expire never sees them (2026-11-28: 28 such files on hen-server). Create makes the data file and its
// meta under the store's lock, so a file it is making is never taken for one.
func (s *Store) ExpireOrphans(before time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".blob")
		if !ok || !ValidID(id) || e.IsDir() {
			continue
		}
		if _, known := s.metas[id]; known {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(before) {
			continue
		}
		if os.Remove(s.dataPath(id)) == nil {
			n++
		}
	}
	return n
}

// ReadToEnd notes that user read TalkBuffer id to its end, and deletes it once every reader has; it answers whether
// it was deleted.
func (s *Store) ReadToEnd(id, user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[id]
	if !ok || m.Kind != TalkBuffer || !m.Complete {
		return false
	}
	if !slices.Contains(m.Read, user) {
		m.Read = append(m.Read, user)
		s.saveMeta(m)
	}
	for _, r := range m.Readers {
		if !slices.Contains(m.Read, r) {
			return false
		}
	}
	s.remove(id)
	return true
}

// SetBurst notes TalkBuffer id's burst id (see Meta.Burst).
func (s *Store) SetBurst(id, burst string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[id]
	if !ok || m.Kind != TalkBuffer || burst == "" || m.Burst == burst {
		return
	}
	m.Burst = burst
	s.saveMeta(m)
}

// UnreadTalkBuffers are the TalkBuffers kept for user that user hasn't read to their end, oldest first.
func (s *Store) UnreadTalkBuffers(user string) []Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Meta
	for _, m := range s.metas {
		if m.Kind == TalkBuffer && m.Track != nil && slices.Contains(m.Readers, user) && !slices.Contains(m.Read, user) {
			out = append(out, *m)
		}
	}
	slices.SortFunc(out, func(a, b Meta) int { return a.Created.Compare(b.Created) })
	return out
}

// TalkBuffersOf are the TalkBuffers user's own pushes made that are still kept, oldest first.
func (s *Store) TalkBuffersOf(user string) []Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Meta
	for _, m := range s.metas {
		if m.Kind == TalkBuffer && m.Track != nil && m.Owner == user {
			out = append(out, *m)
		}
	}
	slices.SortFunc(out, func(a, b Meta) int { return a.Created.Compare(b.Created) })
	return out
}

// ExpireTalkBuffers deletes the TalkBuffers made before before (livekit.talk_buffer_hours), and answers how many.
func (s *Store) ExpireTalkBuffers(before time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, m := range s.metas {
		if m.Kind == TalkBuffer && m.Created.Before(before) {
			s.remove(id)
			n++
		}
	}
	return n
}

// ExpireTracks deletes a saved call's Track blobs whose recording started before before, and answers how many
// (livekit.keep_call_days; 2026-11-23, hen: kept calls are no longer stored forever).
func (s *Store) ExpireTracks(before time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, m := range s.metas {
		if m.Kind == Track && m.Track != nil && m.Track.Recording.Before(before) {
			s.remove(id)
			n++
		}
	}
	return n
}
