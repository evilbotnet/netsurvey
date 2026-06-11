package store

import (
	"database/sql"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

// InterfaceByMAC returns (interfaceID, deviceID) for a MAC, resolving
// merged-device tombstones to the live device.
func (s *Store) InterfaceByMAC(mac string) (ifaceID, deviceID int64, ok bool, err error) {
	err = s.db.QueryRow(`SELECT id, device_id FROM interfaces WHERE mac=?`, mac).
		Scan(&ifaceID, &deviceID)
	if err == sql.ErrNoRows {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	deviceID, err = s.resolveMerged(deviceID)
	return ifaceID, deviceID, err == nil, err
}

// resolveMerged follows merged_into tombstones to the live device id.
func (s *Store) resolveMerged(deviceID int64) (int64, error) {
	for range 10 { // cycle guard
		var into sql.NullInt64
		err := s.db.QueryRow(`SELECT merged_into FROM devices WHERE id=?`, deviceID).Scan(&into)
		if err != nil || !into.Valid {
			return deviceID, err
		}
		deviceID = into.Int64
	}
	return deviceID, nil
}

// FreshestInterfaceByIP returns the interface most recently seen holding ip,
// if that sighting is no older than maxAge.
func (s *Store) FreshestInterfaceByIP(ip string, maxAge time.Duration) (ifaceID, deviceID int64, ok bool, err error) {
	var lastSeen string
	err = s.db.QueryRow(`
		SELECT i.id, i.device_id, h.last_seen
		FROM ip_history h JOIN interfaces i ON i.id = h.interface_id
		WHERE h.ip = ? AND i.mac IS NOT NULL
		ORDER BY h.last_seen DESC LIMIT 1`, ip).Scan(&ifaceID, &deviceID, &lastSeen)
	if err == sql.ErrNoRows {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if time.Since(parseTS(lastSeen)) > maxAge {
		return 0, 0, false, nil
	}
	deviceID, err = s.resolveMerged(deviceID)
	return ifaceID, deviceID, err == nil, err
}

// ProvisionalByIP finds a live ip-keyed provisional device currently holding ip.
func (s *Store) ProvisionalByIP(ip string) (ifaceID, deviceID int64, ok bool, err error) {
	err = s.db.QueryRow(`
		SELECT i.id, d.id
		FROM devices d
		JOIN interfaces i ON i.device_id = d.id AND i.mac IS NULL
		JOIN ip_history h ON h.interface_id = i.id AND h.ip = ?
		WHERE d.identity_kind='ip' AND d.merged_into IS NULL
		ORDER BY h.last_seen DESC LIMIT 1`, ip).Scan(&ifaceID, &deviceID)
	if err == sql.ErrNoRows {
		return 0, 0, false, nil
	}
	return ifaceID, deviceID, err == nil, err
}

// CreateDevice inserts a device plus one interface (mac may be empty for
// provisional ip-keyed devices) and returns both ids.
func (s *Store) CreateDevice(identityKind, mac string, isRandomized bool, vendor string, seen time.Time) (deviceID, ifaceID int64, err error) {
	err = s.writeTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO devices(identity_kind, disc_vendor, first_seen, last_seen)
			VALUES(?,?,?,?)`, identityKind, nullStr(vendor), ts(seen), ts(seen))
		if err != nil {
			return err
		}
		deviceID, _ = res.LastInsertId()
		res, err = tx.Exec(`INSERT INTO interfaces(device_id, mac, is_randomized, vendor, first_seen, last_seen)
			VALUES(?,?,?,?,?,?)`, deviceID, nullStr(mac), boolInt(isRandomized), nullStr(vendor), ts(seen), ts(seen))
		if err != nil {
			return err
		}
		ifaceID, _ = res.LastInsertId()
		return nil
	})
	return deviceID, ifaceID, err
}

// TouchSighting updates last_seen on the interface, its device, and the
// (interface, ip) history row when ip is non-empty.
func (s *Store) TouchSighting(ifaceID, deviceID int64, ip string, seen time.Time) error {
	return s.writeTx(func(tx *sql.Tx) error {
		when := ts(seen)
		if _, err := tx.Exec(`UPDATE interfaces SET last_seen=? WHERE id=? AND last_seen<?`, when, ifaceID, when); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE devices SET last_seen=? WHERE id=? AND last_seen<?`, when, deviceID, when); err != nil {
			return err
		}
		if ip != "" {
			if _, err := tx.Exec(`INSERT INTO ip_history(interface_id, ip, first_seen, last_seen)
				VALUES(?,?,?,?)
				ON CONFLICT(interface_id, ip) DO UPDATE SET last_seen=excluded.last_seen`,
				ifaceID, ip, when, when); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpdateDiscovered overwrites non-empty discovered fields on a device.
// Empty values never clear an existing one. Curated columns are untouched.
func (s *Store) UpdateDiscovered(deviceID int64, hostname, vendor, osName, devType string) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE devices SET
			disc_hostname = COALESCE(?, disc_hostname),
			disc_vendor   = COALESCE(?, disc_vendor),
			disc_os       = COALESCE(?, disc_os),
			disc_dev_type = COALESCE(?, disc_dev_type)
			WHERE id=?`,
			nullStr(hostname), nullStr(vendor), nullStr(osName), nullStr(devType), deviceID)
		return err
	})
}

// UpdateCurated saves user-owned fields. Empty strings are stored as NULL so
// display falls back to discovered values.
func (s *Store) UpdateCurated(deviceID int64, name, category, location, owner, notes, presenceMode, sshUser string, sshPort int, updateManaged bool) error {
	if presenceMode == "" {
		presenceMode = "unknown"
	}
	if sshPort == 0 {
		sshPort = 22
	}
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE devices SET name=?, category=?, location=?, owner=?, notes=?,
			presence_mode=?, ssh_user=?, ssh_port=?, update_managed=? WHERE id=?`,
			nullStr(name), nullStr(category), nullStr(location), nullStr(owner), nullStr(notes),
			presenceMode, nullStr(sshUser), sshPort, boolInt(updateManaged), deviceID)
		return err
	})
}

// AbsorbDevice merges device src into dst: child rows move to dst, curated
// fields fill empty slots on dst, src becomes a tombstone.
func (s *Store) AbsorbDevice(src, dst int64) error {
	if src == dst {
		return nil
	}
	return s.writeTx(func(tx *sql.Tx) error {
		for _, q := range []string{
			`UPDATE interfaces SET device_id=? WHERE device_id=?`,
			`UPDATE services SET device_id=? WHERE device_id=? AND NOT EXISTS (
				SELECT 1 FROM services s2 WHERE s2.device_id=? AND s2.port=services.port
				AND s2.proto=services.proto AND s2.source=services.source)`,
			`UPDATE mdns_services SET device_id=? WHERE device_id=? AND NOT EXISTS (
				SELECT 1 FROM mdns_services m2 WHERE m2.device_id=? AND m2.service_type=mdns_services.service_type
				AND m2.instance IS mdns_services.instance)`,
			`UPDATE OR IGNORE tags SET device_id=? WHERE device_id=?`,
			`UPDATE OR IGNORE secrets SET device_id=? WHERE device_id=?`,
		} {
			args := []any{dst, src}
			if strings.Contains(q, "NOT EXISTS") {
				args = append(args, dst)
			}
			if _, err := tx.Exec(q, args...); err != nil {
				return err
			}
		}
		// Leftover duplicate child rows on src are dropped.
		for _, q := range []string{
			`DELETE FROM services WHERE device_id=?`,
			`DELETE FROM mdns_services WHERE device_id=?`,
			`DELETE FROM tags WHERE device_id=?`,
			`DELETE FROM host_facts WHERE device_id=?`,
		} {
			if _, err := tx.Exec(q, src); err != nil {
				return err
			}
		}
		// Fill curated/discovered gaps on dst from src, widen seen window.
		if _, err := tx.Exec(`UPDATE devices SET
			name          = COALESCE(name,          (SELECT name FROM devices WHERE id=?1)),
			category      = COALESCE(category,      (SELECT category FROM devices WHERE id=?1)),
			location      = COALESCE(location,      (SELECT location FROM devices WHERE id=?1)),
			owner         = COALESCE(owner,         (SELECT owner FROM devices WHERE id=?1)),
			notes         = COALESCE(notes,         (SELECT notes FROM devices WHERE id=?1)),
			ssh_user      = COALESCE(ssh_user,      (SELECT ssh_user FROM devices WHERE id=?1)),
			disc_hostname = COALESCE(disc_hostname, (SELECT disc_hostname FROM devices WHERE id=?1)),
			disc_vendor   = COALESCE(disc_vendor,   (SELECT disc_vendor FROM devices WHERE id=?1)),
			disc_os       = COALESCE(disc_os,       (SELECT disc_os FROM devices WHERE id=?1)),
			disc_dev_type = COALESCE(disc_dev_type, (SELECT disc_dev_type FROM devices WHERE id=?1)),
			first_seen    = MIN(first_seen, (SELECT first_seen FROM devices WHERE id=?1)),
			last_seen     = MAX(last_seen,  (SELECT last_seen FROM devices WHERE id=?1))
			WHERE id=?2`, src, dst); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE devices SET merged_into=? WHERE id=?`, dst, src)
		return err
	})
}

// ListFilter narrows ListDevices output.
type ListFilter struct {
	Search       string // substring on name/hostname/vendor/mac/ip
	IncludeMerged bool
	IncludeEphemeral bool // randomized-MAC devices
}

// ListDevices returns live devices with interfaces, current IPs and tags,
// most recently seen first.
func (s *Store) ListDevices(f ListFilter) ([]*model.Device, error) {
	rows, err := s.db.Query(`SELECT id, identity_kind,
		COALESCE(disc_hostname,''), COALESCE(disc_vendor,''), COALESCE(disc_os,''), COALESCE(disc_dev_type,''),
		COALESCE(name,''), COALESCE(category,''), COALESCE(location,''), COALESCE(owner,''), COALESCE(notes,''),
		presence_mode, COALESCE(ssh_user,''), ssh_port, update_managed,
		first_seen, last_seen, COALESCE(merged_into,0)
		FROM devices ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*model.Device
	for rows.Next() {
		d := &model.Device{}
		var first, last string
		var managed int
		if err := rows.Scan(&d.ID, &d.IdentityKind,
			&d.DiscHostname, &d.DiscVendor, &d.DiscOS, &d.DiscDevType,
			&d.Name, &d.Category, &d.Location, &d.Owner, &d.Notes,
			&d.PresenceMode, &d.SSHUser, &d.SSHPort, &managed,
			&first, &last, &d.MergedInto); err != nil {
			return nil, err
		}
		d.UpdateManaged = managed != 0
		d.FirstSeen, d.LastSeen = parseTS(first), parseTS(last)
		if d.MergedInto != 0 && !f.IncludeMerged {
			continue
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, d := range out {
		if err := s.loadDeviceChildren(d); err != nil {
			return nil, err
		}
	}

	filtered := out[:0]
	for _, d := range out {
		if !f.IncludeEphemeral && isEphemeral(d) {
			continue
		}
		if f.Search != "" && !matchesSearch(d, f.Search) {
			continue
		}
		filtered = append(filtered, d)
	}
	return filtered, nil
}

// GetDevice loads one device with children, or nil if missing.
func (s *Store) GetDevice(id int64) (*model.Device, error) {
	devices, err := s.ListDevices(ListFilter{IncludeMerged: true, IncludeEphemeral: true})
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.ID == id {
			return d, nil
		}
	}
	return nil, nil
}

func (s *Store) loadDeviceChildren(d *model.Device) error {
	rows, err := s.db.Query(`SELECT id, COALESCE(mac,''), is_randomized, COALESCE(vendor,''), first_seen, last_seen
		FROM interfaces WHERE device_id=? ORDER BY last_seen DESC`, d.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var i model.Interface
		var rnd int
		var first, last string
		if err := rows.Scan(&i.ID, &i.MAC, &rnd, &i.Vendor, &first, &last); err != nil {
			rows.Close()
			return err
		}
		i.DeviceID, i.IsRandomized = d.ID, rnd != 0
		i.FirstSeen, i.LastSeen = parseTS(first), parseTS(last)
		d.Interfaces = append(d.Interfaces, i)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.db.Query(`SELECT DISTINCT h.ip FROM ip_history h
		JOIN interfaces i ON i.id=h.interface_id
		WHERE i.device_id=? ORDER BY h.last_seen DESC`, d.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return err
		}
		d.IPs = append(d.IPs, ip)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.db.Query(`SELECT tag FROM tags WHERE device_id=? ORDER BY tag`, d.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		d.Tags = append(d.Tags, t)
	}
	rows.Close()
	return rows.Err()
}

func isEphemeral(d *model.Device) bool {
	if len(d.Interfaces) == 0 {
		return false
	}
	for _, i := range d.Interfaces {
		if !i.IsRandomized {
			return false
		}
	}
	// Curated devices are never hidden, even on randomized MACs.
	return d.Name == ""
}

func matchesSearch(d *model.Device, q string) bool {
	q = strings.ToLower(q)
	hay := []string{d.Name, d.DiscHostname, d.DiscVendor, d.Category, d.Location, d.Notes, d.DiscOS}
	for _, i := range d.Interfaces {
		hay = append(hay, i.MAC)
	}
	hay = append(hay, d.IPs...)
	hay = append(hay, d.Tags...)
	for _, h := range hay {
		if strings.Contains(strings.ToLower(h), q) {
			return true
		}
	}
	return false
}

func (s *Store) SetTags(deviceID int64, tags []string) error {
	return s.writeTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM tags WHERE device_id=?`, deviceID); err != nil {
			return err
		}
		for _, t := range tags {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO tags(device_id, tag) VALUES(?,?)`, deviceID, t); err != nil {
				return err
			}
		}
		return nil
	})
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
