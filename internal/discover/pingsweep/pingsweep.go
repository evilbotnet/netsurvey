// Package pingsweep finds live hosts with unprivileged ICMP echo probes,
// falling back to TCP connect probes for hosts that drop ICMP (common on
// Windows). Its side effect is as important as its results: probing every
// address populates the OS ARP table for the arpcache source.
package pingsweep

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"golang.org/x/sync/errgroup"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
)

var fallbackPorts = []int{22, 80, 443, 8080}

type Source struct {
	Concurrency int
}

func New() *Source { return &Source{Concurrency: 64} }

func (s *Source) Name() string { return model.SourcePing }

func (s *Source) Collect(ctx context.Context, t discover.Target) ([]model.Observation, error) {
	subnets := t.Subnets
	if len(subnets) == 0 {
		subnets = discover.DetectSubnets()
	}
	if len(subnets) == 0 {
		return nil, fmt.Errorf("no RFC1918 subnets detected; pass --subnet")
	}

	var hosts []netip.Addr
	for _, p := range subnets {
		hosts = append(hosts, discover.ExpandPrefix(p)...)
	}

	var (
		mu  sync.Mutex
		out []model.Observation
	)
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(s.Concurrency)
	for _, host := range hosts {
		g.Go(func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			alive := icmpProbe(ctx, host) || tcpProbe(ctx, host)
			if !alive {
				return nil
			}
			obs := model.Observation{
				Source:   model.SourcePing,
				IP:       host.String(),
				Hostname: reverseDNS(ctx, host),
				SeenAt:   time.Now(),
			}
			mu.Lock()
			out = append(out, obs)
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil && ctx.Err() != nil {
		return out, err
	}
	return out, nil
}

func icmpProbe(ctx context.Context, host netip.Addr) bool {
	p, err := probing.NewPinger(host.String())
	if err != nil {
		return false
	}
	p.SetPrivileged(false) // UDP-ICMP: works unprivileged on macOS/Linux
	p.Count = 1
	p.Timeout = 900 * time.Millisecond
	if err := p.RunWithContext(ctx); err != nil {
		return false
	}
	return p.Statistics().PacketsRecv > 0
}

func tcpProbe(ctx context.Context, host netip.Addr) bool {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	for _, port := range fallbackPorts {
		conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", host, port))
		if err == nil {
			conn.Close()
			return true
		}
		// A RST (connection refused) still proves the host is up.
		if opErr, ok := err.(*net.OpError); ok && opErr.Op == "dial" &&
			opErr.Err != nil && opErr.Err.Error() == "connect: connection refused" {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}

func reverseDNS(ctx context.Context, host netip.Addr) string {
	rctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(rctx, host.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	name := names[0]
	for len(name) > 0 && name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	return name
}
