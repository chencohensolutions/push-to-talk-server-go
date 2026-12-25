// Package backup hands a user's pictures, videos and voice messages to their own Journal server, readable and kept
// forever, with no key to keep (2026-12-25, hen: "keep everything forever and avoid saving an encryption key because
// the key can be destroyed"). Only for a user who connected a Journal: their phone then sends, for each file in their
// chats, the key of that one file; this server opens the file as it passes it on, never writing it down opened, and
// forgets the key once the Journal has it. See docs/backup.md.
package backup

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/chencohensolutions/push-to-talk-server-go/blobs"
	"github.com/chencohensolutions/push-to-talk-server-go/discovery"
	"github.com/chencohensolutions/push-to-talk-server-go/enroll"
	"github.com/chencohensolutions/push-to-talk-server-go/store"
)

const (
	// maxWaiting is how many files may wait for one user; a phone that has more sends them later.
	maxWaiting = 10000
	// holdFor is how long the server keeps a file it would otherwise delete because a Journal hasn't taken it: a Journal
	// that never comes back mustn't fill the disk.
	holdFor = 90 * 24 * time.Hour
	// checkEvery is how often a Journal is asked how it is, with nothing to send too: where it is now, and whether the
	// user disconnected Talk there.
	checkEvery = 6 * time.Hour
	// renewBefore is how long before the certificate ends it is renewed.
	renewBefore = 30 * 24 * time.Hour
	// A Journal that doesn't answer is tried again after firstWait, then twice as long each time, up to longestWait.
	firstWait   = time.Minute
	longestWait = time.Hour
	// maxTroubles is how many files in a row a Journal may fail at before the rest wait too.
	maxTroubles = 3
	// maxPiece bounds the piece size a Journal asks for.
	maxPiece = 64 << 20
	// The longest texts a phone may send with a file, as Journal takes them.
	maxText    = 300
	maxCaption = 64 << 10
)

// Problem is why files wait though a Journal is connected.
type Problem string

const (
	NoProblem Problem = ""
	// Unreachable: the Journal server doesn't answer. Tried again by itself.
	Unreachable Problem = "UNREACHABLE"
	// Disconnected: the user disconnected Talk in Journal. They connect again.
	Disconnected Problem = "DISCONNECTED"
	// NoSpace: the Journal's disk is full.
	NoSpace Problem = "NO_SPACE"
	// JournalError: it answers with errors.
	JournalError Problem = "JOURNAL_ERROR"
)

// Errors a phone acts on.
var (
	ErrInvalidLink  = errors.New("not a link Journal made")
	ErrInvalidCode  = errors.New("the code is wrong, used or expired")
	ErrRateLimited  = errors.New("too many tries; wait a minute")
	ErrUnreachable  = errors.New("the Journal server can't be reached from here")
	ErrNotConnected = errors.New("no Journal is connected")
	ErrFull         = errors.New("too many files wait already; send them later")
)

// InvalidFileError is a file of a phone's that can't be backed up as it was described.
type InvalidFileError struct{ Reason string }

func (e *InvalidFileError) Error() string { return e.Reason }

// Part is how a file was sealed.
type Part string

const (
	// Media: a shared picture's or video's file (a preview, a video's clip, an original).
	Media Part = "media"
	// Voice: a voice message.
	Voice Part = "voice"
)

// Request is one file a phone asks to have backed up.
type Request struct {
	Blob string
	Part Part
	Key  []byte // of this file alone
	File File   // without Sha256 and Size
}

// ID names the file in its message, for the user: what BackUp and States answer about.
func (r Request) ID() string { return r.File.Message.ID + "/" + r.Blob }

// Service backs every user who connected a Journal up into it.
type Service struct {
	Store *store.Store
	Blobs *blobs.Store
	// MayRead says whether user may read a blob: nobody backs up what they can't open.
	MayRead func(user string, m blobs.Meta) bool
	// Node finds a Journal whose address changed; nil: only at the addresses known.
	Node *discovery.Node
	// AnyAddress lets a Journal be on this computer's own loopback (tests).
	AnyAddress bool
	Now        func() time.Time

	links   *links
	limiter *enroll.Limiter
	wake    chan struct{}
	holding sync.Mutex

	mu    sync.Mutex
	users map[string]*account
}

// account is what is known of a user's backup while the server runs.
type account struct {
	link    Link
	journal *journal
	busy    bool
	again   bool // more came while it was busy
	problem Problem
	wait    time.Duration // after the last trouble
	next    time.Time     // not before
	checked time.Time
	renewed string // the certificate that takes this one's place
}

// Open reads path (journals.json); a missing file is no Journal yet.
func Open(path string, st *store.Store, files *blobs.Store, mayRead func(string, blobs.Meta) bool, now func() time.Time) (*Service, error) {
	l, err := openLinks(path)
	if err != nil {
		return nil, err
	}
	s := &Service{Store: st, Blobs: files, MayRead: mayRead, Now: now, links: l, limiter: enroll.NewLimiter(now),
		wake: make(chan struct{}, 1), users: map[string]*account{}}
	return s, s.hold()
}

// hold tells the blobs folder which files wait, so they aren't deleted before the Journals have them.
func (s *Service) hold() error {
	s.holding.Lock()
	defer s.holding.Unlock()
	ids, err := s.Store.WaitingBlobs(s.Now().Add(-holdFor))
	if err != nil {
		return err
	}
	s.Blobs.SetHeld(ids)
	return nil
}

func (s *Service) holdOrLog() {
	if err := s.hold(); err != nil {
		log.Printf("Backup: reading what waits: %v", err)
	}
}

// Status is a user's backup, for their phone.
type Status struct {
	Link    *Link // nil: no Journal is connected
	Counts  store.BackupCounts
	Problem Problem
}

func (s *Service) Status(user string) (Status, error) {
	link, ok := s.links.get(user)
	if !ok {
		return Status{}, nil
	}
	counts, err := s.Store.CountBackup(user, link.name())
	if err != nil {
		return Status{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status := Status{Link: &link, Counts: counts}
	if a := s.users[user]; a != nil && a.link.Certificate == link.Certificate {
		status.Problem = a.problem
	}
	return status, nil
}

// Connect connects user's account to the Journal that made link, in place of the one connected.
func (s *Service) Connect(ctx context.Context, user, link string) error {
	invited, err := parseInvite(link)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLink, err)
	}
	if !s.limiter.Allow(user) {
		return ErrRateLimited
	}
	j := s.journalAt(invited.fingerprint, invited.key, invited.addresses, nil)
	defer j.close()
	key, csr, err := newKey()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	e, err := j.enroll(ctx, invited.code, user, csr)
	if err != nil {
		s.limiter.Fail(user)
		log.Printf("Backup: %s couldn't connect a Journal: %v", user, err)
		var answer *answerError
		switch {
		case errors.As(err, &answer) && answer.code == codeInvalidCode:
			return ErrInvalidCode
		case errors.As(err, &answer) && answer.code == codeRateLimited:
			return ErrRateLimited
		case errors.As(err, &answer) && answer.status == http.StatusNotFound:
			return fmt.Errorf("%w: that Journal server is from before Talk's backup", ErrUnreachable)
		}
		return ErrUnreachable
	}
	next := Link{Owner: e.Owner, Fingerprint: invited.fingerprint, DiscoveryKey: invited.key, Certificate: certPEM(e.Certificate),
		Key: key, ConnectedAt: s.Now().UTC(), ExpiresAt: e.ExpiresAt.UTC()}
	if _, err := next.certificate(); err != nil || e.Owner == "" {
		return fmt.Errorf("%w: its certificate isn't for this server's key", ErrUnreachable)
	}
	next.Addresses = j.known()
	next.learn(e.Discovery)
	before, had := s.links.get(user)
	if err := s.links.set(user, next); err != nil {
		return err
	}
	if had && before.name() != next.name() {
		// What waited for the other Journal doesn't go to it any more; the phone sends it for this one.
		if err := s.Store.ForgetWaitingBackup(user); err != nil {
			log.Printf("Backup: forgetting what waited for %s: %v", user, err)
		}
		s.holdOrLog()
		go s.leave(before)
	}
	log.Printf("Backup: %s connected their Journal", user)
	s.nudge(user)
	return nil
}

// learn takes in where a Journal says it is.
func (l *Link) learn(w *whereabouts) {
	if w == nil {
		return
	}
	for _, a := range discovery.HostPorts(w.Addresses) {
		if !slices.Contains(l.Addresses, a) {
			l.Addresses = append(l.Addresses, a)
		}
	}
	// The one that works is first; of the rest the oldest go.
	if n := len(l.Addresses); n > maxAddresses {
		l.Addresses = append(l.Addresses[:1:1], l.Addresses[n-maxAddresses+1:]...)
	}
	if _, err := discovery.ParseKey(w.Key); err == nil {
		l.DiscoveryKey = w.Key
	}
}

// Disconnect ends user's backup: the pass is given back and the keys of what still waits are forgotten. What the
// Journal has stays there.
func (s *Service) Disconnect(user string) error {
	link, ok := s.links.get(user)
	if !ok {
		return nil
	}
	if err := s.links.remove(user); err != nil {
		return err
	}
	if err := s.Store.ForgetWaitingBackup(user); err != nil {
		return err
	}
	s.holdOrLog()
	go s.leave(link)
	log.Printf("Backup: %s disconnected their Journal", user)
	return nil
}

// Forget drops everything of a removed user.
func (s *Service) Forget(user string) {
	if err := s.Disconnect(user); err != nil {
		log.Printf("Backup: disconnecting %s: %v", user, err)
	}
	if err := s.Store.ForgetBackup(user); err != nil {
		log.Printf("Backup: forgetting %s: %v", user, err)
	}
	s.holdOrLog()
}

// leave gives link's pass back to its Journal, if it answers.
func (s *Service) leave(link Link) {
	j, err := s.journalOf(link)
	if err == nil {
		defer j.close()
		err = j.disconnect(context.Background())
	}
	if err != nil {
		log.Printf("Backup: a Journal wasn't told it is disconnected: %v", err)
	}
}

// Pause has user's files wait, or go again.
func (s *Service) Pause(user string, paused bool) error {
	link, ok := s.links.get(user)
	if !ok {
		return ErrNotConnected
	}
	if err := s.links.change(user, link, func(l *Link) { l.Paused = paused }); err != nil {
		return err
	}
	if !paused {
		s.nudge(user)
	}
	return nil
}

// BackUp takes files of user's to hand to their Journal, and answers the state of each. Asked again, it answers how
// far each is: a phone keeps a file on its list until it is BackupSaved.
func (s *Service) BackUp(user string, files []Request) ([]store.BackupState, error) {
	link, ok := s.links.get(user)
	if !ok {
		return nil, ErrNotConnected
	}
	for _, f := range files {
		if err := f.check(); err != nil {
			return nil, err
		}
	}
	states := make([]store.BackupState, len(files))
	added := false
	for i, f := range files {
		state, asked, err := s.Store.BackupStateOf(user, link.name(), f.ID())
		if err != nil {
			return nil, err
		}
		if asked && (state == store.BackupSaved || state == store.BackupWaiting) {
			states[i] = state
			continue
		}
		if m, ok := s.Blobs.Get(f.Blob); !ok || !s.MayRead(user, m) || (m.Kind != blobs.File && m.Kind != blobs.Clip) {
			states[i] = store.BackupGone
			continue
		}
		item, err := json.Marshal(waitingFile{Part: f.Part, File: f.File})
		if err != nil {
			return nil, err
		}
		states[i], err = s.Store.AddBackup(store.BackupItem{User: user, Journal: link.name(), ID: f.ID(), Blob: f.Blob, Key: f.Key,
			Item: item}, maxWaiting, s.Now())
		if err != nil {
			s.holdOrLog()
			if errors.Is(err, store.ErrBackupFull) {
				return nil, ErrFull
			}
			return nil, err
		}
		added = true
	}
	if added {
		s.holdOrLog()
		s.mu.Lock()
		if a := s.users[user]; a != nil {
			a.again = true
		}
		s.mu.Unlock()
		s.poke()
	}
	return states, nil
}

// States is how far user's files with these ids are; one never asked for is missing.
func (s *Service) States(user string, ids []string) (map[string]store.BackupState, error) {
	link, ok := s.links.get(user)
	if !ok {
		return nil, ErrNotConnected
	}
	out := map[string]store.BackupState{}
	for _, id := range ids {
		state, asked, err := s.Store.BackupStateOf(user, link.name(), id)
		if err != nil {
			return nil, err
		}
		if asked {
			out[id] = state
		}
	}
	return out, nil
}

// waitingFile is what the database keeps of a Request besides its key.
type waitingFile struct {
	Part Part `json:"part"`
	File File `json:"file"`
}

func (r Request) check() error {
	f, m := r.File, r.File.Message
	bad := func(reason string) error { return &InvalidFileError{reason} }
	switch {
	case !blobs.ValidID(r.Blob):
		return bad("a blob id is 32 hex digits")
	case len(r.Key) != keyBytes:
		return bad("a file's key is 32 bytes")
	case r.Part != Media && r.Part != Voice:
		return bad("unknown part")
	case r.Part == Voice && f.Kind != "audio":
		return bad("a voice message's kind is audio")
	case f.Kind != "photo" && f.Kind != "video" && f.Kind != "audio":
		return bad("a file is a photo, a video or audio")
	case strings.TrimSpace(f.FileName) == "":
		return bad("the file has no name")
	case m.ID == "" || m.Chat == "" || m.From == "" || m.SentAt.IsZero() || m.Item < 0:
		return bad("the message needs its id, chat, from and sentAt")
	case len(m.Caption) > maxCaption:
		return bad("the caption is too long")
	}
	for _, text := range []string{f.FileName, f.MimeType, m.ID, m.Chat, m.ChatName, m.From, m.FromName} {
		if len(text) > maxText || strings.ContainsFunc(text, unicode.IsControl) {
			return bad(fmt.Sprintf("names are at most %d bytes, without control characters", maxText))
		}
	}
	return nil
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// nudge has user's Journal tried now, whatever went wrong before.
func (s *Service) nudge(user string) {
	s.mu.Lock()
	if a := s.users[user]; a != nil {
		a.next, a.wait, a.checked, a.again = time.Time{}, 0, time.Time{}, true
	}
	s.mu.Unlock()
	s.poke()
}

// Run hands files over until ctx ends: when one comes, and every minute for what couldn't go. Each user's go one after
// another, and no user waits for another's Journal.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	held := s.Now()
	for {
		for _, user := range s.links.users() {
			if a := s.take(user); a != nil {
				go s.pass(ctx, user, a)
			}
		}
		if s.Now().Sub(held) > time.Hour {
			held = s.Now()
			s.holdOrLog()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
	}
}

// take is user's account when there is something to do for it now, marked busy; nil otherwise.
func (s *Service) take(user string) *account {
	link, ok := s.links.get(user)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.users[user]
	if a != nil && a.busy {
		return nil
	}
	if a == nil || a.link.Certificate != link.Certificate {
		if a != nil {
			a.journal.close()
		}
		j, err := s.journalOf(link)
		if err != nil {
			log.Printf("Backup: the Journal of %s: %v", user, err)
			return nil
		}
		next := &account{journal: j}
		if a != nil && a.renewed == link.Certificate {
			next.checked = a.checked // the same Journal, asked just now
		}
		a = next
		s.users[user] = a
	}
	a.link = link
	now := s.Now()
	if now.Before(a.next) {
		return nil
	}
	if now.Sub(a.checked) < checkEvery {
		if link.Paused {
			return nil
		}
		if next, err := s.Store.NextBackup(user, link.name(), 0); err != nil || next == nil {
			return nil
		}
	}
	a.busy, a.again = true, false
	return a
}

// pass checks user's Journal when it is time, and hands over every file that waits.
func (s *Service) pass(ctx context.Context, user string, a *account) {
	err := s.check(ctx, user, a)
	if err == nil && !a.link.Paused {
		err = s.handOver(ctx, user, a)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a.busy = false
	if ctx.Err() != nil {
		return
	}
	if a.again {
		s.poke()
	}
	before := a.problem
	switch {
	case err == nil:
		a.problem, a.wait = NoProblem, 0
	case errors.Is(err, errRefused):
		a.problem = Disconnected
	case errors.Is(err, errNoSpace):
		a.problem = NoSpace
	case errors.Is(err, errUnreachable):
		a.problem = Unreachable
	default:
		a.problem = JournalError
	}
	if err != nil {
		a.wait = min(max(2*a.wait, firstWait), longestWait)
		a.next = s.Now().Add(a.wait)
	}
	if a.problem != before {
		if err != nil {
			log.Printf("Backup of %s: %v; its files wait", user, err)
		} else {
			log.Printf("Backup of %s: goes on", user)
		}
	}
}

// check asks the Journal how it is, every checkEvery, and renews the certificate in its last days.
func (s *Service) check(ctx context.Context, user string, a *account) error {
	s.mu.Lock()
	due := s.Now().Sub(a.checked) >= checkEvery
	s.mu.Unlock()
	if !due {
		return nil
	}
	status, err := a.journal.status(ctx)
	if err != nil {
		return err
	}
	link := a.link
	link.Addresses = a.journal.known()
	link.learn(status.Discovery)
	a.journal.learn(link.Addresses)
	if !slices.Equal(link.Addresses, a.link.Addresses) || link.DiscoveryKey != a.link.DiscoveryKey {
		if err := s.links.change(user, a.link, func(l *Link) { l.Addresses, l.DiscoveryKey = link.Addresses, link.DiscoveryKey }); err != nil {
			log.Printf("Backup of %s: keeping where its Journal is: %v", user, err)
		}
	}
	if a.link.ExpiresAt.Sub(s.Now()) < renewBefore {
		if err := s.renew(ctx, user, a); err != nil {
			log.Printf("Backup of %s: renewing its certificate: %v", user, err)
		}
	}
	s.mu.Lock()
	a.checked = s.Now()
	s.mu.Unlock()
	return nil
}

func (s *Service) renew(ctx context.Context, user string, a *account) error {
	key, csr, err := newKey()
	if err != nil {
		return err
	}
	e, err := a.journal.renew(ctx, csr)
	if err != nil {
		return err
	}
	renewed := Link{Certificate: certPEM(e.Certificate), Key: key}
	if _, err := renewed.certificate(); err != nil {
		return err
	}
	if err := s.links.change(user, a.link, func(l *Link) {
		l.Certificate, l.Key, l.ExpiresAt = renewed.Certificate, renewed.Key, e.ExpiresAt.UTC()
	}); err != nil {
		return err
	}
	// Another pass, at once, finds the new certificate in the link and goes on with it.
	s.mu.Lock()
	a.again, a.renewed = true, renewed.Certificate
	s.mu.Unlock()
	return nil
}

// errNoSpace: the Journal's disk is full.
var errNoSpace = errors.New("the Journal server has no space left")

// handOver hands user's waiting files over, oldest first. A file the Journal has trouble with doesn't hold up those
// after it, unless maxTroubles in a row have it.
func (s *Service) handOver(ctx context.Context, user string, a *account) error {
	var after int64
	var trouble error
	troubles := 0
	ended := false
	defer func() {
		if ended {
			s.holdOrLog()
			if err := s.Store.CleanLog(); err != nil {
				log.Printf("Backup: emptying the database's log: %v", err)
			}
		}
	}()
	for ctx.Err() == nil {
		// Paused, disconnected or connected elsewhere meanwhile: the next pass sees to it.
		if link, ok := s.links.get(user); !ok || link.Paused || link.Certificate != a.link.Certificate {
			return nil
		}
		item, err := s.Store.NextBackup(user, a.link.name(), after)
		if err != nil {
			log.Printf("Backup of %s: %v", user, err)
			return nil
		}
		if item == nil {
			return trouble
		}
		after = item.Seq
		state, err := s.send(ctx, a.journal, item)
		switch {
		case errors.Is(err, errTrouble):
			trouble = err
			if troubles++; troubles >= maxTroubles {
				return err
			}
			continue
		case err != nil:
			return err
		}
		troubles = 0
		if state == store.BackupWaiting {
			continue
		}
		if err := s.Store.EndBackup(item.Seq, state, s.Now()); err != nil {
			log.Printf("Backup of %s: %v", user, err)
			return nil
		}
		ended = true
	}
	return ctx.Err()
}

// send hands one file over and answers its state: still waiting when it isn't all here yet. An error is the
// Journal's, and the file waits.
func (s *Service) send(ctx context.Context, j *journal, item *store.BackupItem) (store.BackupState, error) {
	m, ok := s.Blobs.ForBackup(item.Blob)
	if !ok {
		return store.BackupGone, nil
	}
	if !m.Complete {
		return store.BackupWaiting, nil
	}
	var waiting waitingFile
	if err := json.Unmarshal(item.Item, &waiting); err != nil {
		return store.BackupFailed, nil
	}
	data, err := s.Blobs.OpenData(item.Blob)
	if err != nil {
		log.Printf("Backup: reading blob %s: %v", item.Blob, err)
		return store.BackupWaiting, nil
	}
	defer data.Close()
	file := waiting.File
	var opened plain
	if waiting.Part == Voice {
		voice, lasts, verr := openVoice(data, item.Key, item.Blob)
		opened, err = voice, verr
		file.MimeType, file.DurationMs = "audio/ogg", &lasts
	} else {
		opened, err = openMedia(data, m.Size, item.Key, item.Blob, m.Live)
	}
	if err == nil && item.Sha256 == "" {
		if item.Sha256, err = hashOf(opened); err == nil {
			item.Size = opened.Size()
			err = s.Store.BackupRead(item.Seq, item.Sha256, item.Size)
		}
	}
	switch {
	case errors.Is(err, errNotOpened), err == nil && opened.Size() == 0:
		log.Printf("Backup: blob %s doesn't open with the key its phone sent", item.Blob)
		return store.BackupFailed, nil
	case err != nil:
		log.Printf("Backup: reading blob %s: %v", item.Blob, err)
		return store.BackupWaiting, nil
	}
	file.Sha256, file.Size = item.Sha256, item.Size
	if file.PreviewOf != nil && file.PreviewOf.Sha256 == file.Sha256 {
		file.PreviewOf = nil // it is the original itself
	}
	return deliver(ctx, j, file, opened)
}

// deliver names file to the Journal and sends the bytes it wants.
func deliver(ctx context.Context, j *journal, file File, opened plain) (store.BackupState, error) {
	// Asked again when the Journal has another part of it than this server thought.
	for range 3 {
		begun, err := j.start(ctx, file)
		var answer *answerError
		if errors.As(err, &answer) && !errors.Is(err, errTrouble) && !errors.Is(err, errRefused) {
			log.Printf("Backup: %v", answer)
			return store.BackupFailed, nil
		}
		switch {
		case err != nil:
			return 0, err
		case begun.Kept:
			return store.BackupSaved, nil
		case begun.Rejected == "NO_SPACE":
			return 0, errNoSpace
		case begun.Rejected != "":
			log.Printf("Backup: the Journal server doesn't take a file: %s", begun.Rejected)
			return store.BackupFailed, nil
		case begun.Offset < 0 || begun.Offset >= file.Size || begun.ChunkSize <= 0:
			return 0, fmt.Errorf("%w: it asks for the file from %d of %d", errTrouble, begun.Offset, file.Size)
		}
		body, offset := opened.From(begun.Offset), begun.Offset
		for {
			length := min(begun.ChunkSize, maxPiece, file.Size-offset)
			ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
			kept, next, err := j.piece(ctx, file, body, offset, length)
			cancel()
			if errors.Is(err, errNotOpened) || errors.Is(err, io.ErrUnexpectedEOF) {
				// It opened whole when it was hashed: the disk's trouble, or the blob changed under it.
				return store.BackupWaiting, nil
			}
			if errors.As(err, &answer) && !errors.Is(err, errTrouble) && !errors.Is(err, errRefused) {
				break
			}
			if err != nil {
				return 0, err
			}
			if kept {
				return store.BackupSaved, nil
			}
			if offset += length; next != offset || offset >= file.Size {
				break
			}
		}
	}
	return 0, fmt.Errorf("%w: it didn't take the file whole", errTrouble)
}

// journalOf is link's Journal, reached with its certificate.
func (s *Service) journalOf(link Link) (*journal, error) {
	cert, err := link.certificate()
	if err != nil {
		return nil, err
	}
	return s.journalAt(link.Fingerprint, link.DiscoveryKey, link.Addresses, &cert), nil
}

func (s *Service) journalAt(fingerprint, dhtKey string, addresses []string, cert *tls.Certificate) *journal {
	j := newJournal(fingerprint, addresses, cert)
	j.anyAddress = s.AnyAddress
	if key, err := discovery.ParseKey(dhtKey); err == nil && s.Node != nil {
		j.lookup = func(ctx context.Context) ([]string, error) {
			record, err := s.Node.LookupJournal(ctx, key, fingerprint)
			return discovery.HostPorts(record.Addresses), err
		}
	}
	return j
}
