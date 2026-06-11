CREATE TABLE devices (
  id              INTEGER PRIMARY KEY,
  identity_kind   TEXT NOT NULL DEFAULT 'mac',      -- mac | ip (provisional) | manual
  -- discovered (scan-owned)
  disc_hostname   TEXT,
  disc_vendor     TEXT,
  disc_os         TEXT,
  disc_dev_type   TEXT,
  -- curated (user-owned; NULL = fall through to discovered)
  name            TEXT,
  category        TEXT,
  location        TEXT,
  owner           TEXT,
  notes           TEXT,
  presence_mode   TEXT NOT NULL DEFAULT 'unknown',   -- always-on|intermittent|retired|unknown
  ssh_user        TEXT,
  ssh_port        INTEGER NOT NULL DEFAULT 22,
  update_managed  INTEGER NOT NULL DEFAULT 0,
  first_seen      TEXT NOT NULL,
  last_seen       TEXT NOT NULL,
  merged_into     INTEGER REFERENCES devices(id)
);
CREATE INDEX idx_devices_last_seen ON devices(last_seen);

CREATE TABLE interfaces (
  id            INTEGER PRIMARY KEY,
  device_id     INTEGER NOT NULL REFERENCES devices(id),
  mac           TEXT UNIQUE,                         -- normalized aa:bb:cc:dd:ee:ff; NULL for provisional
  is_randomized INTEGER NOT NULL DEFAULT 0,
  vendor        TEXT,
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL
);
CREATE INDEX idx_interfaces_device ON interfaces(device_id);

CREATE TABLE ip_history (
  id           INTEGER PRIMARY KEY,
  interface_id INTEGER NOT NULL REFERENCES interfaces(id),
  ip           TEXT NOT NULL,
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  UNIQUE(interface_id, ip)
);
CREATE INDEX idx_ip_history_ip ON ip_history(ip);

CREATE TABLE services (
  id          INTEGER PRIMARY KEY,
  device_id   INTEGER NOT NULL REFERENCES devices(id),
  port        INTEGER NOT NULL,
  proto       TEXT NOT NULL DEFAULT 'tcp',
  state       TEXT NOT NULL DEFAULT 'open',
  service     TEXT,
  product     TEXT,
  version     TEXT,
  source      TEXT NOT NULL,                         -- nmap|mdns|ssh
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  UNIQUE(device_id, port, proto, source)
);

CREATE TABLE mdns_services (
  id           INTEGER PRIMARY KEY,
  device_id    INTEGER NOT NULL REFERENCES devices(id),
  service_type TEXT NOT NULL,
  instance     TEXT,
  port         INTEGER,
  txt          TEXT,                                 -- JSON array
  last_seen    TEXT NOT NULL,
  UNIQUE(device_id, service_type, instance)
);

CREATE TABLE host_facts (
  device_id        INTEGER PRIMARY KEY REFERENCES devices(id),
  os_name          TEXT,
  kernel           TEXT,
  distro           TEXT,
  arch             TEXT,
  uptime_seconds   INTEGER,
  pkg_manager      TEXT,
  pkg_count        INTEGER,
  updates_pending  INTEGER,
  security_updates INTEGER,
  reboot_required  INTEGER,
  listening_ports  TEXT,                             -- JSON
  containers       TEXT,                             -- JSON
  collected_at     TEXT NOT NULL
);

CREATE TABLE tags (
  device_id INTEGER NOT NULL REFERENCES devices(id),
  tag       TEXT NOT NULL,
  PRIMARY KEY (device_id, tag)
);

CREATE TABLE scans (
  id          INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL,
  status      TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  summary     TEXT
);

CREATE TABLE sightings (
  id       INTEGER PRIMARY KEY,
  scan_id  INTEGER NOT NULL REFERENCES scans(id),
  source   TEXT NOT NULL,
  mac      TEXT,
  ip       TEXT,
  hostname TEXT,
  raw      TEXT,
  seen_at  TEXT NOT NULL
);
CREATE INDEX idx_sightings_scan ON sightings(scan_id);

CREATE TABLE secrets (
  id         INTEGER PRIMARY KEY,
  device_id  INTEGER REFERENCES devices(id),         -- NULL = global
  label      TEXT NOT NULL,
  username   TEXT,
  ciphertext BLOB NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(device_id, label)
);

CREATE TABLE update_runs (
  id           INTEGER PRIMARY KEY,
  started_at   TEXT NOT NULL,
  finished_at  TEXT,
  dry_run      INTEGER NOT NULL,
  initiated_by TEXT NOT NULL
);

CREATE TABLE update_run_hosts (
  run_id      INTEGER NOT NULL REFERENCES update_runs(id),
  device_id   INTEGER NOT NULL REFERENCES devices(id),
  status      TEXT NOT NULL,                         -- pending|running|ok|failed|skipped
  exit_code   INTEGER,
  started_at  TEXT,
  finished_at TEXT,
  log         TEXT,
  PRIMARY KEY (run_id, device_id)
);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
