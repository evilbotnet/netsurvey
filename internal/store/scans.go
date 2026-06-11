package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

func (s *Store) BeginScan(kind string, started time.Time) (int64, error) {
	var id int64
	err := s.writeTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO scans(kind, status, started_at) VALUES(?,?,?)`,
			kind, "running", ts(started))
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	return id, err
}

func (s *Store) FinishScan(id int64, status string, summary any, finished time.Time) error {
	raw, _ := json.Marshal(summary)
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE scans SET status=?, finished_at=?, summary=? WHERE id=?`,
			status, ts(finished), string(raw), id)
		return err
	})
}

// InsertSighting records raw per-scan evidence for debugging and history.
func (s *Store) InsertSighting(scanID int64, obs model.Observation) error {
	raw, _ := json.Marshal(obs)
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO sightings(scan_id, source, mac, ip, hostname, raw, seen_at)
			VALUES(?,?,?,?,?,?,?)`,
			scanID, obs.Source, nullStr(obs.MAC), nullStr(obs.IP), nullStr(obs.Hostname),
			string(raw), ts(obs.SeenAt))
		return err
	})
}

func (s *Store) ListScans(limit int) ([]model.Scan, error) {
	rows, err := s.db.Query(`SELECT id, kind, status, started_at, COALESCE(finished_at,''), COALESCE(summary,'')
		FROM scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Scan
	for rows.Next() {
		var sc model.Scan
		var started, finished string
		if err := rows.Scan(&sc.ID, &sc.Kind, &sc.Status, &started, &finished, &sc.Summary); err != nil {
			return nil, err
		}
		sc.StartedAt = parseTS(started)
		if finished != "" {
			sc.FinishedAt = parseTS(finished)
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Sighting is one raw evidence row from a scan.
type Sighting struct {
	ID       int64
	Source   string
	MAC      string
	IP       string
	Hostname string
	Raw      string
	SeenAt   time.Time
}

func (s *Store) ListSightings(scanID int64) ([]Sighting, error) {
	rows, err := s.db.Query(`SELECT id, source, COALESCE(mac,''), COALESCE(ip,''), COALESCE(hostname,''), COALESCE(raw,''), seen_at
		FROM sightings WHERE scan_id=? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sighting
	for rows.Next() {
		var sg Sighting
		var seen string
		if err := rows.Scan(&sg.ID, &sg.Source, &sg.MAC, &sg.IP, &sg.Hostname, &sg.Raw, &seen); err != nil {
			return nil, err
		}
		sg.SeenAt = parseTS(seen)
		out = append(out, sg)
	}
	return out, rows.Err()
}
