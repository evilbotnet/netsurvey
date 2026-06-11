package store

import (
	"database/sql"
	"time"
)

// CreateUpdateRun records a new update run and returns its id.
func (s *Store) CreateUpdateRun(dryRun bool, initiatedBy string, deviceIDs []int64) (int64, error) {
	var runID int64
	err := s.writeTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO update_runs(started_at, dry_run, initiated_by) VALUES(?,?,?)`,
			ts(time.Now()), boolInt(dryRun), initiatedBy)
		if err != nil {
			return err
		}
		runID, _ = res.LastInsertId()
		for _, id := range deviceIDs {
			if _, err := tx.Exec(`INSERT INTO update_run_hosts(run_id, device_id, status) VALUES(?,?,'pending')`,
				runID, id); err != nil {
				return err
			}
		}
		return nil
	})
	return runID, err
}

// UpdateRunHost mutates one host's row in a run (status, log append, exit).
func (s *Store) SetUpdateHostStatus(runID, deviceID int64, status string) error {
	return s.writeTx(func(tx *sql.Tx) error {
		var startCol string
		if status == "running" {
			startCol = `, started_at=` + quote(ts(time.Now()))
		}
		_, err := tx.Exec(`UPDATE update_run_hosts SET status=?`+startCol+` WHERE run_id=? AND device_id=?`,
			status, runID, deviceID)
		return err
	})
}

// AppendUpdateLog appends to a host's log (capped) for live tailing.
func (s *Store) AppendUpdateLog(runID, deviceID int64, chunk string) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE update_run_hosts
			SET log = substr(COALESCE(log,'') || ?, -262144)
			WHERE run_id=? AND device_id=?`, chunk, runID, deviceID)
		return err
	})
}

// FinishUpdateHost records terminal status and exit code.
func (s *Store) FinishUpdateHost(runID, deviceID int64, status string, exitCode int) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE update_run_hosts SET status=?, exit_code=?, finished_at=? WHERE run_id=? AND device_id=?`,
			status, exitCode, ts(time.Now()), runID, deviceID)
		return err
	})
}

func (s *Store) FinishUpdateRun(runID int64) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE update_runs SET finished_at=? WHERE id=?`, ts(time.Now()), runID)
		return err
	})
}

// UpdateRun is a run header.
type UpdateRun struct {
	ID          int64
	StartedAt   time.Time
	FinishedAt  time.Time
	DryRun      bool
	InitiatedBy string
}

// UpdateRunHost is one host's progress within a run.
type UpdateRunHost struct {
	DeviceID   int64
	DeviceName string
	Status     string
	ExitCode   int
	StartedAt  time.Time
	FinishedAt time.Time
	Log        string
}

func (s *Store) GetUpdateRun(runID int64) (*UpdateRun, []UpdateRunHost, error) {
	var run UpdateRun
	var started, finished string
	var dry int
	err := s.db.QueryRow(`SELECT id, started_at, COALESCE(finished_at,''), dry_run, initiated_by
		FROM update_runs WHERE id=?`, runID).Scan(&run.ID, &started, &finished, &dry, &run.InitiatedBy)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	run.StartedAt = parseTS(started)
	if finished != "" {
		run.FinishedAt = parseTS(finished)
	}
	run.DryRun = dry != 0

	rows, err := s.db.Query(`SELECT h.device_id,
		COALESCE(d.name, d.disc_hostname, d.disc_vendor, ''), h.status,
		COALESCE(h.exit_code,0), COALESCE(h.started_at,''), COALESCE(h.finished_at,''), COALESCE(h.log,'')
		FROM update_run_hosts h JOIN devices d ON d.id=h.device_id
		WHERE h.run_id=? ORDER BY d.id`, runID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var hosts []UpdateRunHost
	for rows.Next() {
		var h UpdateRunHost
		var started, finished string
		if err := rows.Scan(&h.DeviceID, &h.DeviceName, &h.Status, &h.ExitCode, &started, &finished, &h.Log); err != nil {
			return nil, nil, err
		}
		if started != "" {
			h.StartedAt = parseTS(started)
		}
		if finished != "" {
			h.FinishedAt = parseTS(finished)
		}
		hosts = append(hosts, h)
	}
	return &run, hosts, rows.Err()
}

func (s *Store) ListUpdateRuns(limit int) ([]UpdateRun, error) {
	rows, err := s.db.Query(`SELECT id, started_at, COALESCE(finished_at,''), dry_run, initiated_by
		FROM update_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UpdateRun
	for rows.Next() {
		var run UpdateRun
		var started, finished string
		var dry int
		if err := rows.Scan(&run.ID, &started, &finished, &dry, &run.InitiatedBy); err != nil {
			return nil, err
		}
		run.StartedAt = parseTS(started)
		if finished != "" {
			run.FinishedAt = parseTS(finished)
		}
		run.DryRun = dry != 0
		out = append(out, run)
	}
	return out, rows.Err()
}

// ManagedDevices returns devices with update_managed set and an ssh_user.
func (s *Store) ManagedDevices() ([]ManagedDevice, error) {
	rows, err := s.db.Query(`SELECT d.id, COALESCE(d.name, d.disc_hostname, d.disc_vendor,''),
		COALESCE(d.ssh_user,''), d.ssh_port, COALESCE(f.pkg_manager,'')
		FROM devices d LEFT JOIN host_facts f ON f.device_id=d.id
		WHERE d.update_managed=1 AND d.ssh_user IS NOT NULL AND d.merged_into IS NULL
		ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedDevice
	for rows.Next() {
		var m ManagedDevice
		if err := rows.Scan(&m.ID, &m.Name, &m.SSHUser, &m.SSHPort, &m.PkgManager); err != nil {
			return nil, err
		}
		// Resolve the freshest IP separately.
		s.db.QueryRow(`SELECT h.ip FROM ip_history h JOIN interfaces i ON i.id=h.interface_id
			WHERE i.device_id=? ORDER BY h.last_seen DESC LIMIT 1`, m.ID).Scan(&m.IP)
		out = append(out, m)
	}
	return out, rows.Err()
}

// ManagedDevice is a host eligible for the update runner.
type ManagedDevice struct {
	ID         int64
	Name       string
	IP         string
	SSHUser    string
	SSHPort    int
	PkgManager string
}

func quote(s string) string { return "'" + s + "'" }
