CREATE TABLE command_runs (
  id           INTEGER PRIMARY KEY,
  device_id    INTEGER NOT NULL REFERENCES devices(id),
  command      TEXT NOT NULL,
  status       TEXT NOT NULL,          -- ok|failed|timeout|error
  exit_code    INTEGER,
  output       TEXT,
  initiated_by TEXT NOT NULL,          -- web|cli
  started_at   TEXT NOT NULL,
  finished_at  TEXT
);
CREATE INDEX idx_command_runs_device ON command_runs(device_id, id);
