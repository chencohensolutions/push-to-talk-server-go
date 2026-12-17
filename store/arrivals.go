package store

import (
	"database/sql"
	"errors"
	"time"
)

// Arrival watches ("Tell me when" › It arrives; 2026-12-17, hen: "why bother danas phone? can't tge server handle
// this?"). The server tells a phone once its user's messages to a contact, or to a group, were taken by the other side
// (docs/messaging.md, "Arrival watches"). Two tables:
//
//   - arrivals: for each recipient device, each sending user and each conversation ("" one to one, else the group's
//     id), the newest envelope queued for it and whether the device acknowledged that one. Written in the same
//     transaction as the queue, so it holds what the queue held. Only an Ack sets taken: an envelope that leaves the
//     queue by expiry or by a revocation never counts as having arrived.
//   - watches: the devices waiting to be told, one row per (asking device, conversation), until it is told, cancelled,
//     revoked or expired.
//
// Both say only who queued for whom and when, which the queue says already.
const arrivalsSchema = `
CREATE TABLE IF NOT EXISTS arrivals (
	user TEXT NOT NULL,
	device INTEGER NOT NULL,
	sender TEXT NOT NULL,
	conv TEXT NOT NULL,
	id TEXT NOT NULL,
	at INTEGER NOT NULL,
	taken INTEGER NOT NULL,
	PRIMARY KEY (user, device, sender, conv)
);
CREATE INDEX IF NOT EXISTS arrivals_id ON arrivals (user, device, id);
CREATE INDEX IF NOT EXISTS arrivals_at ON arrivals (at);
CREATE INDEX IF NOT EXISTS arrivals_sender ON arrivals (sender);
CREATE TABLE IF NOT EXISTS watches (
	user TEXT NOT NULL,
	device INTEGER NOT NULL,
	peer TEXT NOT NULL,
	grp TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (user, device, peer, grp)
);
CREATE INDEX IF NOT EXISTS watches_peer ON watches (peer);
CREATE INDEX IF NOT EXISTS watches_grp ON watches (grp);
CREATE INDEX IF NOT EXISTS watches_created ON watches (created_at);
`

// Arrival is the newest envelope one sender queued for one device in one conversation.
type Arrival struct {
	Device int
	// When it was queued (milliseconds since 1970, the envelope's server_timestamp).
	At int64
	// The device acknowledged it.
	Taken bool
}

// Taken names a sender and conversation whose newest envelope a device just acknowledged (Ack).
type Taken struct {
	Sender string
	Conv   string
}

// Watch is a device waiting to hear that its user's messages arrived: at Peer (one to one) or at every member of
// Group (one of the two is set).
type Watch struct {
	Asker Device
	Peer  string
	Group string
	// When it was set, milliseconds since 1970.
	CreatedAt int64
}

// ErrTooManyWatches is SetWatch refusing: the device has the most watches it may.
var ErrTooManyWatches = errors.New("too many arrival watches")

// recordArrival keeps e as the newest envelope from its sender in its conversation for its device, not taken.
func recordArrival(tx *sql.Tx, e Queued, now time.Time) error {
	_, err := tx.Exec(`INSERT OR REPLACE INTO arrivals VALUES (?, ?, ?, ?, ?, ?, 0)`, e.To.User, e.To.Number, e.Sender,
		e.Conv, e.ID, now.UnixMilli())
	return err
}

// takeArrival marks id taken where it is the newest envelope of its sender for d, and says which.
func takeArrival(tx *sql.Tx, d Device, id string) ([]Taken, error) {
	rows, err := tx.Query(`SELECT sender, conv FROM arrivals WHERE user = ? AND device = ? AND id = ? AND taken = 0`,
		d.User, d.Number, id)
	if err != nil {
		return nil, err
	}
	var out []Taken
	for rows.Next() {
		var t Taken
		if err := rows.Scan(&t.Sender, &t.Conv); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return nil, err
	}
	_, err = tx.Exec(`UPDATE arrivals SET taken = 1 WHERE user = ? AND device = ? AND id = ?`, d.User, d.Number, id)
	return out, err
}

// Arrivals is, for each device of user that has one, the newest envelope sender queued for it in conv.
func (s *Store) Arrivals(user, sender, conv string) ([]Arrival, error) {
	rows, err := s.db.Query(`SELECT device, at, taken FROM arrivals WHERE user = ? AND sender = ? AND conv = ?`,
		user, sender, conv)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Arrival
	for rows.Next() {
		var a Arrival
		if err := rows.Scan(&a.Device, &a.At, &a.Taken); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetWatch keeps w (again: its time is renewed), unless its device has limit others already.
func (s *Store) SetWatch(w Watch, limit int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM watches WHERE user = ? AND device = ? AND NOT (peer = ? AND grp = ?)`,
		w.Asker.User, w.Asker.Number, w.Peer, w.Group).Scan(&n); err != nil {
		return err
	}
	if n >= limit {
		return ErrTooManyWatches
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO watches VALUES (?, ?, ?, ?, ?)`, w.Asker.User, w.Asker.Number, w.Peer,
		w.Group, w.CreatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

// TakeWatch deletes w and says whether it was there: of two callers that take the same watch, one gets true. Used to
// tell a watch once, and to cancel one.
func (s *Store) TakeWatch(w Watch) (bool, error) {
	r, err := s.db.Exec(`DELETE FROM watches WHERE user = ? AND device = ? AND peer = ? AND grp = ?`, w.Asker.User,
		w.Asker.Number, w.Peer, w.Group)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// WatchesFor is every watch of sender's devices on conv: one to one (conv "") at peer, else the group conv.
func (s *Store) WatchesFor(sender, peer, conv string) ([]Watch, error) {
	query, args := `SELECT user, device, peer, grp, created_at FROM watches WHERE user = ? AND grp = ? AND peer = ?`,
		[]any{sender, "", peer}
	if conv != "" {
		query, args = `SELECT user, device, peer, grp, created_at FROM watches WHERE user = ? AND grp = ?`, []any{sender, conv}
	}
	return s.watches(query, args...)
}

// Watches is every watch of d.
func (s *Store) Watches(d Device) ([]Watch, error) {
	return s.watches(`SELECT user, device, peer, grp, created_at FROM watches WHERE user = ? AND device = ?`, d.User, d.Number)
}

func (s *Store) watches(query string, args ...any) ([]Watch, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Watch
	for rows.Next() {
		var w Watch
		if err := rows.Scan(&w.Asker.User, &w.Asker.Number, &w.Peer, &w.Group, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ForgetPeer deletes what is kept of a removed user as the other side: the arrivals of what it sent, and the watches
// on it (they are dropped, not told).
func (s *Store) ForgetPeer(user string) error {
	if _, err := s.db.Exec(`DELETE FROM arrivals WHERE sender = ?`, user); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM watches WHERE peer = ?`, user)
	return err
}

// ForgetGroup deletes the watches on a deleted group, and the arrivals of what was sent in it.
func (s *Store) ForgetGroup(group string) error {
	if _, err := s.db.Exec(`DELETE FROM arrivals WHERE conv = ?`, group); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM watches WHERE grp = ?`, group)
	return err
}
