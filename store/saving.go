package store

import "time"

// The devices saving their battery (docs/messaging.md, "Saving battery"; 2026-12-22, hen). Kept here because it matters
// most while the device is away, and must outlive a restart of the server.
const savingSchema = `
CREATE TABLE IF NOT EXISTS saving (
	user TEXT NOT NULL,
	device INTEGER NOT NULL,
	connect INTEGER NOT NULL,
	at INTEGER NOT NULL,
	PRIMARY KEY (user, device)
);
`

// Saving is one device's word that it is saving its battery.
type Saving struct {
	Device Device
	// Others may connect it anyway.
	Connect bool
	// When it last said so.
	At time.Time
}

// SetSaving keeps that a device is saving, replacing what it said before.
func (s *Store) SetSaving(v Saving) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO saving VALUES (?, ?, ?, ?)`, v.Device.User, v.Device.Number, v.Connect, v.At.UnixMilli())
	return err
}

// StopSaving forgets that d is saving, or every device of d.User when d.Number is 0.
func (s *Store) StopSaving(d Device) error {
	where, args := deviceWhere(d)
	_, err := s.db.Exec(`DELETE FROM saving WHERE `+where, args...)
	return err
}

// Savings is every device that said it is saving.
func (s *Store) Savings() ([]Saving, error) {
	rows, err := s.db.Query(`SELECT user, device, connect, at FROM saving`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Saving
	for rows.Next() {
		var v Saving
		var at int64
		if err := rows.Scan(&v.Device.User, &v.Device.Number, &v.Connect, &at); err != nil {
			return nil, err
		}
		v.At = time.UnixMilli(at)
		out = append(out, v)
	}
	return out, rows.Err()
}
