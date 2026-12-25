package store

import (
	"database/sql"
	"errors"
	"time"
)

// What users' phones asked this server to hand to their Journal (package backup, docs/backup.md): one row per file and
// the message it was in. Until the Journal has it a row holds the file's key and what the message says of it, the only
// place where this server keeps a way to read what a user sent; both are emptied once it is over. The rows stay, so a
// phone that asks again is told, and nothing is sent twice.
const backupSchema = `
CREATE TABLE IF NOT EXISTS backup (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	user TEXT NOT NULL,
	journal TEXT NOT NULL,
	id TEXT NOT NULL,
	blob TEXT NOT NULL,
	state INTEGER NOT NULL,
	key BLOB,
	item BLOB,
	sha256 TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	added_at INTEGER NOT NULL,
	done_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE (user, journal, id)
);
CREATE INDEX IF NOT EXISTS backup_waiting ON backup (state, user, journal, seq);
`

// BackupState is how far a file is.
type BackupState int

const (
	// BackupWaiting: this server has its key and hands it over when it can.
	BackupWaiting BackupState = iota
	// BackupSaved: the Journal said it keeps it.
	BackupSaved
	// BackupGone: this server no longer has the file.
	BackupGone
	// BackupFailed: the key doesn't open the file, or the Journal won't take it. It isn't tried again by itself.
	BackupFailed
)

// BackupItem is one file of a message to hand to a user's Journal.
type BackupItem struct {
	Seq     int64
	User    string
	Journal string // which Journal, as package backup names it
	ID      string // the file in the message, unique for the user
	Blob    string
	State   BackupState
	Key     []byte
	Item    []byte // what package backup needs to know, JSON
	// The opened file, once it was read whole.
	Sha256 string
	Size   int64
}

// ErrBackupFull is AddBackup refusing: too many files wait already.
var ErrBackupFull = errors.New("too many files wait to be backed up")

// AddBackup keeps i as waiting and answers its state. One that is saved stays saved, and one that waits already stays
// as it is; one that was gone or failed waits again with what i says now. At most limit wait for a user.
func (s *Store) AddBackup(i BackupItem, limit int, now time.Time) (BackupState, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var state BackupState
	err = tx.QueryRow(`SELECT state FROM backup WHERE user = ? AND journal = ? AND id = ?`, i.User, i.Journal, i.ID).Scan(&state)
	if err == nil && (state == BackupSaved || state == BackupWaiting) {
		return state, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var waiting int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM backup WHERE state = ? AND user = ?`, BackupWaiting, i.User).Scan(&waiting); err != nil {
		return 0, err
	}
	if waiting >= limit {
		return 0, ErrBackupFull
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO backup (user, journal, id, blob, state, key, item, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		i.User, i.Journal, i.ID, i.Blob, BackupWaiting, i.Key, i.Item, now.UnixMilli()); err != nil {
		return 0, err
	}
	return BackupWaiting, tx.Commit()
}

// BackupStateOf is the state of user's file id, and whether it was ever asked for.
func (s *Store) BackupStateOf(user, journal, id string) (BackupState, bool, error) {
	var state BackupState
	err := s.db.QueryRow(`SELECT state FROM backup WHERE user = ? AND journal = ? AND id = ?`, user, journal, id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return state, err == nil, err
}

// NextBackup is user's next waiting file after seq, oldest first; nil when there is none.
func (s *Store) NextBackup(user, journal string, after int64) (*BackupItem, error) {
	i := BackupItem{User: user, Journal: journal}
	err := s.db.QueryRow(`SELECT seq, id, blob, key, item, sha256, size FROM backup
		WHERE state = ? AND user = ? AND journal = ? AND seq > ? ORDER BY seq LIMIT 1`, BackupWaiting, user, journal, after).
		Scan(&i.Seq, &i.ID, &i.Blob, &i.Key, &i.Item, &i.Sha256, &i.Size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

// BackupRead keeps the sha256 and size of the opened file, so it is read whole for them only once.
func (s *Store) BackupRead(seq int64, sha256 string, size int64) error {
	_, err := s.db.Exec(`UPDATE backup SET sha256 = ?, size = ? WHERE seq = ?`, sha256, size, seq)
	return err
}

// EndBackup ends a waiting file in state, and forgets its key and what its message said.
func (s *Store) EndBackup(seq int64, state BackupState, now time.Time) error {
	_, err := s.db.Exec(`UPDATE backup SET state = ?, key = NULL, item = NULL, done_at = ? WHERE seq = ?`, state,
		now.UnixMilli(), seq)
	return err
}

// CleanLog empties SQLite's write-ahead log into the database, so the keys EndBackup forgot aren't left in it either.
func (s *Store) CleanLog() error {
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// WaitingBlobs are the blobs of every file that waits and was asked for after since.
func (s *Store) WaitingBlobs(since time.Time) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT DISTINCT blob FROM backup WHERE state = ? AND added_at > ?`, BackupWaiting, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var blob string
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		out[blob] = true
	}
	return out, rows.Err()
}

// BackupCounts is how many of a user's files are in each state, and when the last was saved (zero: none was).
type BackupCounts struct {
	Waiting, Saved, Gone, Failed int
	LastSaved                    time.Time
}

// CountBackup counts user's files for journal.
func (s *Store) CountBackup(user, journal string) (BackupCounts, error) {
	var c BackupCounts
	rows, err := s.db.Query(`SELECT state, COUNT(*), MAX(done_at) FROM backup WHERE user = ? AND journal = ? GROUP BY state`, user, journal)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var state BackupState
		var n int
		var at int64
		if err := rows.Scan(&state, &n, &at); err != nil {
			return c, err
		}
		switch state {
		case BackupWaiting:
			c.Waiting = n
		case BackupSaved:
			c.Saved = n
			c.LastSaved = time.UnixMilli(at).UTC()
		case BackupGone:
			c.Gone = n
		case BackupFailed:
			c.Failed = n
		}
	}
	return c, rows.Err()
}

// ForgetWaitingBackup drops what still waits for user, with its keys: they disconnected their Journal.
func (s *Store) ForgetWaitingBackup(user string) error {
	_, err := s.db.Exec(`DELETE FROM backup WHERE user = ? AND state = ?`, user, BackupWaiting)
	return err
}

// ForgetBackup drops everything kept of user's backup.
func (s *Store) ForgetBackup(user string) error {
	_, err := s.db.Exec(`DELETE FROM backup WHERE user = ?`, user)
	return err
}
