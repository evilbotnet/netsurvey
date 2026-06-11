// Package mdns browses DNS-SD service advertisements. It meta-queries
// _services._dns-sd._udp to enumerate advertised types, unions them with a
// list of common types (some devices answer direct queries but not the
// meta-query), then browses each type. Results are additive only: a device
// asleep during the browse simply produces nothing.
package mdns

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/zeroconf/v2"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
)

// commonTypes are browsed even if the meta-query misses them.
var commonTypes = []string{
	"_ssh._tcp", "_sftp-ssh._tcp", "_http._tcp", "_https._tcp",
	"_smb._tcp", "_afpovertcp._tcp", "_nfs._tcp",
	"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
	"_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_spotify-connect._tcp",
	"_sonos._tcp", "_homekit._tcp", "_hap._tcp", "_matter._tcp",
	"_esphomelib._tcp", "_arduino._tcp", "_octoprint._tcp",
	"_workstation._tcp", "_adisk._tcp", "_smartenergy._tcp",
	"_home-assistant._tcp", "_prometheus-http._tcp",
}

type Source struct {
	MetaWindow   time.Duration // meta-query browse window
	BrowseWindow time.Duration // per-type browse window
}

func New() *Source {
	return &Source{MetaWindow: 3 * time.Second, BrowseWindow: 5 * time.Second}
}

func (s *Source) Name() string { return model.SourceMDNS }

func (s *Source) Collect(ctx context.Context, _ discover.Target) ([]model.Observation, error) {
	types := map[string]bool{}
	for _, t := range commonTypes {
		types[t] = true
	}
	for _, t := range s.metaBrowse(ctx) {
		types[t] = true
	}

	// Browse all types concurrently; collate per IP.
	var (
		mu    sync.Mutex
		byIP  = map[string]*model.Observation{}
		now   = time.Now()
	)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for t := range types {
		wg.Add(1)
		go func(svcType string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			entries := make(chan *zeroconf.ServiceEntry, 16)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for e := range entries {
					mu.Lock()
					recordEntry(byIP, svcType, e, now)
					mu.Unlock()
				}
			}()
			bctx, cancel := context.WithTimeout(ctx, s.BrowseWindow)
			zeroconf.Browse(bctx, svcType, "local.", entries)
			cancel()
			<-done
		}(t)
	}
	wg.Wait()

	out := make([]model.Observation, 0, len(byIP))
	for _, o := range byIP {
		out = append(out, *o)
	}
	return out, nil
}

// metaBrowse enumerates advertised service types via the DNS-SD meta-query.
func (s *Source) metaBrowse(ctx context.Context) []string {
	entries := make(chan *zeroconf.ServiceEntry, 32)
	var types []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range entries {
			// The meta-query returns types as instance names, e.g.
			// instance "_ssh" + service "_tcp" (shapes vary by library
			// version; normalize defensively).
			t := e.Instance
			if !strings.Contains(t, "._") {
				suffix := "._tcp"
				if strings.Contains(e.Service, "_udp") {
					suffix = "._udp"
				}
				t += suffix
			}
			if strings.HasPrefix(t, "_") {
				types = append(types, t)
			}
		}
	}()
	bctx, cancel := context.WithTimeout(ctx, s.MetaWindow)
	zeroconf.Browse(bctx, "_services._dns-sd._udp", "local.", entries)
	cancel()
	<-done
	return types
}

func recordEntry(byIP map[string]*model.Observation, svcType string, e *zeroconf.ServiceEntry, now time.Time) {
	hostname := strings.TrimSuffix(strings.TrimSuffix(e.HostName, "."), ".local")
	svc := model.MDNSSvc{
		ServiceType: svcType,
		Instance:    e.Instance,
		Port:        e.Port,
		TXT:         e.Text,
	}
	for _, ip := range e.AddrIPv4 {
		key := ip.String()
		o, ok := byIP[key]
		if !ok {
			o = &model.Observation{
				Source:   model.SourceMDNS,
				IP:       key,
				Hostname: hostname,
				SeenAt:   now,
			}
			byIP[key] = o
		}
		if o.Hostname == "" {
			o.Hostname = hostname
		}
		o.MDNS = append(o.MDNS, svc)
	}
}
