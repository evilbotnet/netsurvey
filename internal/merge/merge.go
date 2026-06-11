// Package merge reconciles normalized observations into the device
// registry. Identity rules: MAC is primary; IP-only observations resolve
// through recent ip_history; unresolvable IPs become provisional devices
// that are absorbed once a MAC is learned for that IP.
package merge

import (
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/store"
)

// ipFreshness is how recent an ip_history row must be for an IP-only
// observation to be attributed to that interface. Long enough to cover an
// enrichment pass after discovery, short enough to survive DHCP churn.
const ipFreshness = 6 * time.Hour

// Hostname source precedence (higher wins).
var hostnameRank = map[string]int{
	model.SourceSSH:   50,
	model.SourceMDNS:  40,
	model.SourceUniFi: 30,
	model.SourcePing:  20, // reverse DNS
	model.SourceDNS:   20,
	model.SourceNmap:  15,
}

// OS source precedence.
var osRank = map[string]int{
	model.SourceSSH:   50,
	model.SourceNmap:  40,
	model.SourceUniFi: 30,
}

// Reconcile applies a batch of observations to the registry and records
// them as sightings under scanID. MAC-bearing observations are processed
// first so that IP-only ones can resolve against fresh ip_history.
func Reconcile(st *store.Store, scanID int64, observations []model.Observation) error {
	var withMAC, ipOnly []model.Observation
	for _, o := range observations {
		o.MAC = model.NormalizeMAC(o.MAC)
		if o.MAC != "" && model.IsNoiseMAC(o.MAC) {
			continue
		}
		if o.SeenAt.IsZero() {
			o.SeenAt = time.Now()
		}
		if o.MAC != "" {
			withMAC = append(withMAC, o)
		} else if o.IP != "" {
			ipOnly = append(ipOnly, o)
		}
	}

	// deviceObs accumulates every observation attributed to a device so
	// field precedence is computed across all sources in this batch.
	deviceObs := map[int64][]model.Observation{}

	for _, o := range withMAC {
		deviceID, ifaceID, err := ensureByMAC(st, o)
		if err != nil {
			return err
		}
		if err := st.TouchSighting(ifaceID, deviceID, o.IP, o.SeenAt); err != nil {
			return err
		}
		deviceObs[deviceID] = append(deviceObs[deviceID], o)
	}

	for _, o := range ipOnly {
		deviceID, ifaceID, err := ensureByIP(st, o)
		if err != nil {
			return err
		}
		if err := st.TouchSighting(ifaceID, deviceID, o.IP, o.SeenAt); err != nil {
			return err
		}
		deviceObs[deviceID] = append(deviceObs[deviceID], o)
	}

	for deviceID, group := range deviceObs {
		if err := applyFields(st, deviceID, group); err != nil {
			return err
		}
	}

	if scanID != 0 {
		for _, o := range observations {
			if o.MAC == "" && o.IP == "" {
				continue
			}
			if err := st.InsertSighting(scanID, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureByMAC finds or creates the device for a MAC-bearing observation,
// absorbing any provisional ip-keyed device that held the same IP.
func ensureByMAC(st *store.Store, o model.Observation) (deviceID, ifaceID int64, err error) {
	ifaceID, deviceID, ok, err := st.InterfaceByMAC(o.MAC)
	if err != nil {
		return 0, 0, err
	}
	if !ok {
		deviceID, ifaceID, err = st.CreateDevice("mac", o.MAC, model.IsRandomizedMAC(o.MAC), o.Vendor, o.SeenAt)
		if err != nil {
			return 0, 0, err
		}
	}
	if o.IP != "" {
		// A provisional device may exist from an earlier IP-only sighting.
		_, provID, found, err := st.ProvisionalByIP(o.IP)
		if err != nil {
			return 0, 0, err
		}
		if found && provID != deviceID {
			if err := st.AbsorbDevice(provID, deviceID); err != nil {
				return 0, 0, err
			}
		}
	}
	return deviceID, ifaceID, nil
}

// ensureByIP attributes an IP-only observation to an existing interface via
// fresh ip_history, an existing provisional device, or a new provisional.
func ensureByIP(st *store.Store, o model.Observation) (deviceID, ifaceID int64, err error) {
	ifaceID, deviceID, ok, err := st.FreshestInterfaceByIP(o.IP, ipFreshness)
	if err != nil {
		return 0, 0, err
	}
	if ok {
		return deviceID, ifaceID, nil
	}
	ifaceID, deviceID, ok, err = st.ProvisionalByIP(o.IP)
	if err != nil {
		return 0, 0, err
	}
	if ok {
		return deviceID, ifaceID, nil
	}
	deviceID, ifaceID, err = st.CreateDevice("ip", "", false, o.Vendor, o.SeenAt)
	return deviceID, ifaceID, err
}

// applyFields writes the best discovered values for a device from a batch
// of observations, then persists ports, mDNS services, host facts and
// UniFi long-memory data.
func applyFields(st *store.Store, deviceID int64, group []model.Observation) error {
	var hostname, osName, vendor, devType string
	bestHost, bestOS := -1, -1
	for _, o := range group {
		if o.Hostname != "" && hostnameRank[o.Source] > bestHost {
			bestHost = hostnameRank[o.Source]
			hostname = o.Hostname
		}
		if o.OS != "" && osRank[o.Source] > bestOS {
			bestOS = osRank[o.Source]
			osName = o.OS
		}
		if vendor == "" {
			vendor = o.Vendor
		}
		if devType == "" {
			devType = o.DevType
		}
		if o.UniFi != nil && o.UniFi.Alias != "" && hostnameRank[model.SourceUniFi] > bestHost {
			bestHost = hostnameRank[model.SourceUniFi]
			hostname = o.UniFi.Alias
		}
	}
	if devType == "" {
		devType = GuessDeviceType(vendor, osName)
	}
	if err := st.UpdateDiscovered(deviceID, hostname, vendor, osName, devType); err != nil {
		return err
	}

	for _, o := range group {
		if len(o.Ports) > 0 {
			if err := st.UpsertServices(deviceID, o.Source, o.Ports, o.SeenAt); err != nil {
				return err
			}
		}
		if len(o.MDNS) > 0 {
			if err := st.UpsertMDNS(deviceID, o.MDNS, o.SeenAt); err != nil {
				return err
			}
		}
		if o.Facts != nil {
			if err := st.UpsertHostFacts(deviceID, o.Facts); err != nil {
				return err
			}
		}
		if o.UniFi != nil {
			if err := st.WidenSeenWindow(deviceID, o.UniFi.FirstSeen, o.UniFi.LastSeen); err != nil {
				return err
			}
		}
	}
	return nil
}

// GuessDeviceType maps vendor/OS strings to a coarse device category.
func GuessDeviceType(vendor, osName string) string {
	v := strings.ToLower(vendor + " " + osName)
	switch {
	case strings.Contains(v, "raspberry"):
		return "sbc"
	case strings.Contains(v, "espressif"), strings.Contains(v, "arduino"),
		strings.Contains(v, "particle"):
		return "mcu"
	case strings.Contains(v, "ubiquiti"):
		return "network"
	case strings.Contains(v, "synology"), strings.Contains(v, "qnap"):
		return "nas"
	case strings.Contains(v, "hewlett"), strings.Contains(v, "canon"),
		strings.Contains(v, "epson"), strings.Contains(v, "brother"):
		return "printer"
	case strings.Contains(v, "sonos"), strings.Contains(v, "roku"):
		return "media"
	case strings.Contains(v, "nvidia"):
		return "sbc"
	case strings.Contains(v, "apple"), strings.Contains(v, "intel"),
		strings.Contains(v, "micro-star"), strings.Contains(v, "asustek"),
		strings.Contains(v, "gigabyte"), strings.Contains(v, "windows"),
		strings.Contains(v, "linux"), strings.Contains(v, "macos"):
		return "computer"
	case strings.Contains(v, "amazon"), strings.Contains(v, "google"),
		strings.Contains(v, "tuya"), strings.Contains(v, "shelly"):
		return "iot"
	}
	return ""
}
