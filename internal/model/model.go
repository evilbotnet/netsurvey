// Package model holds the domain types shared across netsurvey packages.
// Discovery sources emit Observations; the merge package reconciles them
// into the device registry; the store package persists them.
package model

import "time"

// Source names, used for sightings and field precedence.
const (
	SourcePing  = "ping"
	SourceARP   = "arp"
	SourceDNS   = "dns"
	SourceMDNS  = "mdns"
	SourceNmap  = "nmap"
	SourceUniFi = "unifi"
	SourceSSH   = "ssh"
)

// Observation is one normalized sighting of a host by a discovery source.
// Every collector reduces its native output to this shape; nothing else
// crosses the discover/merge boundary.
type Observation struct {
	Source   string
	MAC      string // normalized aa:bb:cc:dd:ee:ff, may be empty
	IP       string
	Hostname string
	Vendor   string
	OS       string
	DevType  string
	Ports    []PortObs
	MDNS     []MDNSSvc
	UniFi    *UniFiMeta
	Facts    *HostFacts
	SeenAt   time.Time
}

type PortObs struct {
	Port    int
	Proto   string // tcp|udp
	State   string
	Service string
	Product string
	Version string
}

type MDNSSvc struct {
	ServiceType string // _ssh._tcp
	Instance    string
	Port        int
	TXT         []string
}

// UniFiMeta carries router-side knowledge about a client.
type UniFiMeta struct {
	Alias      string
	Wired      bool
	Network    string
	APMAC      string
	SwitchPort int
	FirstSeen  time.Time
	LastSeen   time.Time
	Offline    bool // came from the all-known-clients list, not currently connected
}

// HostFacts is the result of SSH enrichment on a credentialed host.
type HostFacts struct {
	OSName          string
	Kernel          string
	Distro          string
	Arch            string
	UptimeSeconds   int64
	PkgManager      string // apt|dnf|none
	PkgCount        int
	UpdatesPending  int
	SecurityUpdates int
	RebootRequired  bool
	ListeningPorts  string // JSON
	Containers      string // JSON
	CollectedAt     time.Time
}

// Device is a registry row with discovered and curated field groups.
// Curated fields are user-owned; NULL (empty) falls through to discovered.
type Device struct {
	ID           int64
	IdentityKind string // mac | ip | manual

	// Discovered (scan-owned).
	DiscHostname string
	DiscVendor   string
	DiscOS       string
	DiscDevType  string

	// Curated (user-owned).
	Name          string
	Category      string
	Location      string
	Owner         string
	Notes         string
	PresenceMode  string // always-on|intermittent|retired|unknown
	SSHUser       string
	SSHPort       int
	UpdateManaged bool

	FirstSeen  time.Time
	LastSeen   time.Time
	MergedInto int64 // 0 = live

	// Loaded by queries, not columns on devices.
	Interfaces []Interface
	IPs        []string // current IPs, freshest first
	Tags       []string
}

// EffectiveName returns the curated name, falling back to discovered
// hostname, then vendor, then primary MAC/IP.
func (d *Device) EffectiveName() string {
	switch {
	case d.Name != "":
		return d.Name
	case d.DiscHostname != "":
		return d.DiscHostname
	case d.DiscVendor != "":
		return d.DiscVendor
	case len(d.Interfaces) > 0 && d.Interfaces[0].MAC != "":
		return d.Interfaces[0].MAC
	case len(d.IPs) > 0:
		return d.IPs[0]
	}
	return "(unknown)"
}

type Interface struct {
	ID           int64
	DeviceID     int64
	MAC          string // empty for provisional ip-keyed devices
	IsRandomized bool
	Vendor       string
	FirstSeen    time.Time
	LastSeen     time.Time
}

type Scan struct {
	ID         int64
	Kind       string // full|quick|ssh-only|unifi-only
	Status     string // running|done|failed|partial
	StartedAt  time.Time
	FinishedAt time.Time
	Summary    string // JSON
}
