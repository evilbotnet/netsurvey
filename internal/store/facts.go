package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

// UpsertServices records open ports/services for a device from one source.
func (s *Store) UpsertServices(deviceID int64, source string, ports []model.PortObs, seen time.Time) error {
	if len(ports) == 0 {
		return nil
	}
	return s.writeTx(func(tx *sql.Tx) error {
		when := ts(seen)
		for _, p := range ports {
			proto := p.Proto
			if proto == "" {
				proto = "tcp"
			}
			state := p.State
			if state == "" {
				state = "open"
			}
			if _, err := tx.Exec(`INSERT INTO services(device_id, port, proto, state, service, product, version, source, first_seen, last_seen)
				VALUES(?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(device_id, port, proto, source) DO UPDATE SET
					state=excluded.state,
					service=COALESCE(excluded.service, service),
					product=COALESCE(excluded.product, product),
					version=COALESCE(excluded.version, version),
					last_seen=excluded.last_seen`,
				deviceID, p.Port, proto, state, nullStr(p.Service), nullStr(p.Product), nullStr(p.Version),
				source, when, when); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) UpsertMDNS(deviceID int64, svcs []model.MDNSSvc, seen time.Time) error {
	if len(svcs) == 0 {
		return nil
	}
	return s.writeTx(func(tx *sql.Tx) error {
		when := ts(seen)
		for _, m := range svcs {
			txt, _ := json.Marshal(m.TXT)
			if _, err := tx.Exec(`INSERT INTO mdns_services(device_id, service_type, instance, port, txt, last_seen)
				VALUES(?,?,?,?,?,?)
				ON CONFLICT(device_id, service_type, instance) DO UPDATE SET
					port=excluded.port, txt=excluded.txt, last_seen=excluded.last_seen`,
				deviceID, m.ServiceType, nullStr(m.Instance), m.Port, string(txt), when); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) UpsertHostFacts(deviceID int64, f *model.HostFacts) error {
	return s.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO host_facts(device_id, os_name, kernel, distro, arch,
			uptime_seconds, pkg_manager, pkg_count, updates_pending, security_updates,
			reboot_required, listening_ports, containers, collected_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(device_id) DO UPDATE SET
				os_name=excluded.os_name, kernel=excluded.kernel, distro=excluded.distro,
				arch=excluded.arch, uptime_seconds=excluded.uptime_seconds,
				pkg_manager=excluded.pkg_manager, pkg_count=excluded.pkg_count,
				updates_pending=excluded.updates_pending, security_updates=excluded.security_updates,
				reboot_required=excluded.reboot_required, listening_ports=excluded.listening_ports,
				containers=excluded.containers, collected_at=excluded.collected_at`,
			deviceID, f.OSName, f.Kernel, f.Distro, f.Arch,
			f.UptimeSeconds, f.PkgManager, f.PkgCount, f.UpdatesPending, f.SecurityUpdates,
			boolInt(f.RebootRequired), f.ListeningPorts, f.Containers, ts(f.CollectedAt))
		return err
	})
}

// HostFacts returns the latest SSH facts for a device, or nil.
func (s *Store) HostFacts(deviceID int64) (*model.HostFacts, error) {
	f := &model.HostFacts{}
	var reboot int
	var collected string
	err := s.db.QueryRow(`SELECT COALESCE(os_name,''), COALESCE(kernel,''), COALESCE(distro,''), COALESCE(arch,''),
		COALESCE(uptime_seconds,0), COALESCE(pkg_manager,''), COALESCE(pkg_count,0), COALESCE(updates_pending,0),
		COALESCE(security_updates,0), COALESCE(reboot_required,0), COALESCE(listening_ports,''), COALESCE(containers,''),
		collected_at FROM host_facts WHERE device_id=?`, deviceID).
		Scan(&f.OSName, &f.Kernel, &f.Distro, &f.Arch, &f.UptimeSeconds, &f.PkgManager,
			&f.PkgCount, &f.UpdatesPending, &f.SecurityUpdates, &reboot, &f.ListeningPorts,
			&f.Containers, &collected)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.RebootRequired = reboot != 0
	f.CollectedAt = parseTS(collected)
	return f, nil
}

// WidenSeenWindow extends a device's first/last seen range (e.g. from UniFi's
// long-memory client list) without otherwise touching it.
func (s *Store) WidenSeenWindow(deviceID int64, first, last time.Time) error {
	return s.writeTx(func(tx *sql.Tx) error {
		if !first.IsZero() {
			if _, err := tx.Exec(`UPDATE devices SET first_seen=MIN(first_seen, ?) WHERE id=?`, ts(first), deviceID); err != nil {
				return err
			}
		}
		if !last.IsZero() {
			if _, err := tx.Exec(`UPDATE devices SET last_seen=MAX(last_seen, ?) WHERE id=?`, ts(last), deviceID); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeviceService is a row for the device detail page.
type DeviceService struct {
	Port     int
	Proto    string
	State    string
	Service  string
	Product  string
	Version  string
	Source   string
	LastSeen time.Time
}

func (s *Store) ListServices(deviceID int64) ([]DeviceService, error) {
	rows, err := s.db.Query(`SELECT port, proto, state, COALESCE(service,''), COALESCE(product,''),
		COALESCE(version,''), source, last_seen FROM services WHERE device_id=? ORDER BY port, source`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceService
	for rows.Next() {
		var v DeviceService
		var last string
		if err := rows.Scan(&v.Port, &v.Proto, &v.State, &v.Service, &v.Product, &v.Version, &v.Source, &last); err != nil {
			return nil, err
		}
		v.LastSeen = parseTS(last)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ListMDNS(deviceID int64) ([]model.MDNSSvc, error) {
	rows, err := s.db.Query(`SELECT service_type, COALESCE(instance,''), COALESCE(port,0), COALESCE(txt,'[]')
		FROM mdns_services WHERE device_id=? ORDER BY service_type`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.MDNSSvc
	for rows.Next() {
		var m model.MDNSSvc
		var txt string
		if err := rows.Scan(&m.ServiceType, &m.Instance, &m.Port, &txt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(txt), &m.TXT)
		out = append(out, m)
	}
	return out, rows.Err()
}
