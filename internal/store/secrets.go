package store

import (
	"database/sql"
	"time"
)

// SecretEntry is a stored encrypted secret. Ciphertext is age-armored; the
// plaintext is never persisted.
type SecretEntry struct {
	ID        int64
	DeviceID  int64 // 0 = global
	Label     string
	Username  string
	Ciphertext []byte
	UpdatedAt time.Time
}

// PutSecret inserts or updates a secret by (device, label).
func (s *Store) PutSecret(deviceID int64, label, username string, ciphertext []byte) error {
	var dev any
	if deviceID != 0 {
		dev = deviceID
	}
	now := ts(time.Now())
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO secrets(device_id, label, username, ciphertext, created_at, updated_at)
			VALUES(?,?,?,?,?,?)
			ON CONFLICT(device_id, label) DO UPDATE SET
				username=excluded.username, ciphertext=excluded.ciphertext, updated_at=excluded.updated_at`,
			dev, label, nullStr(username), ciphertext, now, now)
		return err
	})
}

// ListSecrets returns secrets for a device (deviceID 0 = global), without
// decrypting them.
func (s *Store) ListSecrets(deviceID int64) ([]SecretEntry, error) {
	var rows *sql.Rows
	var err error
	if deviceID == 0 {
		rows, err = s.db.Query(`SELECT id, COALESCE(device_id,0), label, COALESCE(username,''), ciphertext, updated_at
			FROM secrets WHERE device_id IS NULL ORDER BY label`)
	} else {
		rows, err = s.db.Query(`SELECT id, COALESCE(device_id,0), label, COALESCE(username,''), ciphertext, updated_at
			FROM secrets WHERE device_id=? ORDER BY label`, deviceID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretEntry
	for rows.Next() {
		var e SecretEntry
		var updated string
		if err := rows.Scan(&e.ID, &e.DeviceID, &e.Label, &e.Username, &e.Ciphertext, &updated); err != nil {
			return nil, err
		}
		e.UpdatedAt = parseTS(updated)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Secret loads one secret by id.
func (s *Store) Secret(id int64) (*SecretEntry, error) {
	var e SecretEntry
	var updated string
	err := s.db.QueryRow(`SELECT id, COALESCE(device_id,0), label, COALESCE(username,''), ciphertext, updated_at
		FROM secrets WHERE id=?`, id).Scan(&e.ID, &e.DeviceID, &e.Label, &e.Username, &e.Ciphertext, &updated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.UpdatedAt = parseTS(updated)
	return &e, nil
}

func (s *Store) DeleteSecret(id int64) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM secrets WHERE id=?`, id)
		return err
	})
}
