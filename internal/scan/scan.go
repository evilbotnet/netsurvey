// Package scan orchestrates discovery sources into a two-phase pipeline:
// phase 1 finds hosts (ping sweep feeding the ARP cache, plus mDNS/UniFi in
// parallel); phase 2 enriches the responsive IPs (nmap, SSH facts). A
// failing source marks the scan partial, never failed.
package scan

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/merge"
	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/store"
)

type Options struct {
	Kind    string // quick|full
	Subnets []netip.Prefix
}

// SourceStatus is the per-source progress snapshot shown in the UI.
type SourceStatus struct {
	Name  string `json:"name"`
	State string `json:"state"` // pending|running|done|failed|skipped
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
}

type Status struct {
	Running    bool           `json:"running"`
	ScanID     int64          `json:"scan_id"`
	Kind       string         `json:"kind"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Result     string         `json:"result"` // done|partial|failed while finished
	Sources    []SourceStatus `json:"sources"`
}

// Runner executes scans one at a time and exposes progress.
type Runner struct {
	Store *store.Store
	// Sweep runs first and populates the ARP cache, which ARP then reads.
	Sweep discover.Source
	ARP   discover.Source
	// Parallel sources run alongside the sweep (mdns, unifi).
	Parallel []discover.Source
	// Enrich sources run against live IPs after phase 1 (nmap, sshfacts).
	Enrich []discover.Source

	mu      sync.Mutex
	status  Status
	running bool
}

// Snapshot returns a copy of the current scan status.
func (r *Runner) Snapshot() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.status
	st.Sources = append([]SourceStatus(nil), r.status.Sources...)
	return st
}

func (r *Runner) setSource(name, state string, count int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.status.Sources {
		if r.status.Sources[i].Name == name {
			r.status.Sources[i].State = state
			r.status.Sources[i].Count = count
			if err != nil {
				r.status.Sources[i].Error = err.Error()
			}
			return
		}
	}
}

// Run executes one scan. Returns store.ErrBusy-like error if already running.
func (r *Runner) Run(ctx context.Context, opts Options) (Status, error) {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return r.status, fmt.Errorf("a scan is already running")
	}
	r.running = true

	sources := []discover.Source{r.Sweep, r.ARP}
	sources = append(sources, r.Parallel...)
	sources = append(sources, r.Enrich...)
	statuses := make([]SourceStatus, 0, len(sources))
	for _, s := range sources {
		if s != nil {
			statuses = append(statuses, SourceStatus{Name: s.Name(), State: "pending"})
		}
	}
	r.status = Status{Running: true, Kind: opts.Kind, StartedAt: time.Now(), Sources: statuses}
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.running = false
		r.status.Running = false
		if r.status.FinishedAt.IsZero() {
			r.status.FinishedAt = time.Now()
		}
		r.mu.Unlock()
	}()

	scanID, err := r.Store.BeginScan(opts.Kind, time.Now())
	if err != nil {
		return r.Snapshot(), err
	}
	r.mu.Lock()
	r.status.ScanID = scanID
	r.mu.Unlock()

	target := discover.Target{Subnets: opts.Subnets}

	var (
		obsMu    sync.Mutex
		phase1   []model.Observation
		failures int
		total    int
	)
	collect := func(src discover.Source, t discover.Target) []model.Observation {
		if src == nil {
			return nil
		}
		total++
		r.setSource(src.Name(), "running", 0, nil)
		obs, err := src.Collect(ctx, t)
		if err != nil {
			r.setSource(src.Name(), "failed", len(obs), err)
			obsMu.Lock()
			failures++
			obsMu.Unlock()
		} else {
			r.setSource(src.Name(), "done", len(obs), nil)
		}
		return obs
	}

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		// Strict ordering: the sweep populates the ARP table.
		obs := collect(r.Sweep, target)
		obs = append(obs, collect(r.ARP, target)...)
		obsMu.Lock()
		phase1 = append(phase1, obs...)
		obsMu.Unlock()
		return nil
	})
	for _, src := range r.Parallel {
		g.Go(func() error {
			obs := collect(src, target)
			obsMu.Lock()
			phase1 = append(phase1, obs...)
			obsMu.Unlock()
			return nil
		})
	}
	g.Wait()
	_ = gctx

	if err := merge.Reconcile(r.Store, scanID, phase1); err != nil {
		r.Store.FinishScan(scanID, "failed", map[string]string{"error": err.Error()}, time.Now())
		return r.Snapshot(), err
	}

	// Phase 2: enrich live IPs.
	if len(r.Enrich) > 0 && ctx.Err() == nil {
		live := liveIPs(phase1)
		if len(live) > 0 {
			enrichTarget := discover.Target{Subnets: opts.Subnets, LiveIPs: live}
			var phase2 []model.Observation
			g2, _ := errgroup.WithContext(ctx)
			for _, src := range r.Enrich {
				g2.Go(func() error {
					obs := collect(src, enrichTarget)
					obsMu.Lock()
					phase2 = append(phase2, obs...)
					obsMu.Unlock()
					return nil
				})
			}
			g2.Wait()
			if err := merge.Reconcile(r.Store, scanID, phase2); err != nil {
				r.Store.FinishScan(scanID, "failed", map[string]string{"error": err.Error()}, time.Now())
				return r.Snapshot(), err
			}
		} else {
			for _, src := range r.Enrich {
				r.setSource(src.Name(), "skipped", 0, nil)
			}
		}
	}

	result := "done"
	switch {
	case failures > 0 && failures >= total:
		result = "failed"
	case failures > 0:
		result = "partial"
	}
	r.mu.Lock()
	r.status.Result = result
	r.status.FinishedAt = time.Now()
	summary := map[string]any{}
	for _, s := range r.status.Sources {
		summary[s.Name] = map[string]any{"state": s.State, "count": s.Count, "error": s.Error}
	}
	r.mu.Unlock()
	if err := r.Store.FinishScan(scanID, result, summary, time.Now()); err != nil {
		return r.Snapshot(), err
	}
	return r.Snapshot(), nil
}

func liveIPs(obs []model.Observation) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, o := range obs {
		if o.IP == "" {
			continue
		}
		addr, err := netip.ParseAddr(o.IP)
		if err != nil || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}
