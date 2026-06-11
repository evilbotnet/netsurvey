package store

import (
	"database/sql"
	"time"
)

// CommandRun is one ad-hoc remote command and its result.
type CommandRun struct {
	ID          int64
	DeviceID    int64
	Command     string
	Status      string // ok|failed|timeout|error
	ExitCode    int
	Output      string
	InitiatedBy string
	StartedAt   time.Time
	FinishedAt  time.Time
}

// CreateCommandRun records a command as started and returns its id.
func (s *Store) CreateCommandRun(deviceID int64, command, initiatedBy string) (int64, error) {
	var id int64
	err := s.writeTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO command_runs(device_id, command, status, initiated_by, started_at)
			VALUES(?,?,?,?,?)`, deviceID, command, "running", initiatedBy, ts(time.Now()))
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	return id, err
}

// FinishCommandRun records the terminal result. Output is capped.
func (s *Store) FinishCommandRun(id int64, status string, exitCode int, output string) error {
	const cap = 256 * 1024
	if len(output) > cap {
		output = output[:cap] + "\n…[truncated]"
	}
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE command_runs SET status=?, exit_code=?, output=?, finished_at=? WHERE id=?`,
			status, exitCode, output, ts(time.Now()), id)
		return err
	})
}

func (s *Store) GetCommandRun(id int64) (*CommandRun, error) {
	var c CommandRun
	var started, finished string
	var exit sql.NullInt64
	err := s.db.QueryRow(`SELECT id, device_id, command, status, exit_code, COALESCE(output,''), initiated_by, started_at, COALESCE(finished_at,'')
		FROM command_runs WHERE id=?`, id).
		Scan(&c.ID, &c.DeviceID, &c.Command, &c.Status, &exit, &c.Output, &c.InitiatedBy, &started, &finished)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.ExitCode = int(exit.Int64)
	c.StartedAt = parseTS(started)
	if finished != "" {
		c.FinishedAt = parseTS(finished)
	}
	return &c, nil
}

// ListCommandRuns returns recent commands for a device, newest first.
func (s *Store) ListCommandRuns(deviceID int64, limit int) ([]CommandRun, error) {
	rows, err := s.db.Query(`SELECT id, device_id, command, status, COALESCE(exit_code,0), COALESCE(output,''),
		initiated_by, started_at, COALESCE(finished_at,'')
		FROM command_runs WHERE device_id=? ORDER BY id DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommandRun
	for rows.Next() {
		var c CommandRun
		var started, finished string
		if err := rows.Scan(&c.ID, &c.DeviceID, &c.Command, &c.Status, &c.ExitCode, &c.Output,
			&c.InitiatedBy, &started, &finished); err != nil {
			return nil, err
		}
		c.StartedAt = parseTS(started)
		if finished != "" {
			c.FinishedAt = parseTS(finished)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
