// Package discover defines the interface all discovery sources implement.
// Sources emit normalized model.Observations and know nothing about storage.
package discover

import (
	"context"
	"net/netip"

	"github.com/evilbotnet/netsurvey/internal/model"
)

// Target describes what a scan should cover.
type Target struct {
	// Subnets to sweep, e.g. 192.168.1.0/24. Auto-detected when empty.
	Subnets []netip.Prefix
	// LiveIPs is populated after phase 1 for enrichment sources (nmap, ssh).
	LiveIPs []netip.Addr
}

// Source is one discovery mechanism (ping sweep, ARP cache, mDNS, ...).
type Source interface {
	Name() string
	Collect(ctx context.Context, t Target) ([]model.Observation, error)
}
