// Package arpcache reads the operating system's ARP/neighbor table. Run it
// after a ping sweep: the sweep populates the table, including devices that
// answer ARP but drop ICMP.
package arpcache

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/oui"
)

type Source struct{}

func New() *Source { return &Source{} }

func (s *Source) Name() string { return model.SourceARP }

func (s *Source) Collect(ctx context.Context, _ discover.Target) ([]model.Observation, error) {
	entries, err := readTable(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []model.Observation
	for _, e := range entries {
		mac := model.NormalizeMAC(e.MAC)
		if mac == "" || model.IsNoiseMAC(mac) || isNoiseIP(e.IP) {
			continue
		}
		out = append(out, model.Observation{
			Source: model.SourceARP,
			MAC:    mac,
			IP:     e.IP,
			Vendor: oui.Lookup(mac),
			SeenAt: now,
		})
	}
	return out, nil
}

type entry struct {
	IP  string
	MAC string
}

func readTable(ctx context.Context) ([]entry, error) {
	switch runtime.GOOS {
	case "linux":
		if data, err := os.ReadFile("/proc/net/arp"); err == nil {
			return parseProcNetARP(string(data)), nil
		}
		out, err := exec.CommandContext(ctx, "ip", "neigh", "show").Output()
		if err != nil {
			return nil, err
		}
		return parseIPNeigh(string(out)), nil
	case "windows":
		out, err := exec.CommandContext(ctx, "arp", "-a").Output()
		if err != nil {
			return nil, err
		}
		return parseWindowsARP(string(out)), nil
	default: // darwin and other BSDs
		out, err := exec.CommandContext(ctx, "arp", "-an").Output()
		if err != nil {
			return nil, err
		}
		return parseBSDARP(string(out)), nil
	}
}

func isNoiseIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	return addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLoopback() || addr.IsUnspecified()
}
