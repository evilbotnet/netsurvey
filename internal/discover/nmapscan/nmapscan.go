// Package nmapscan shells out to nmap (when installed) for port/service
// detection on hosts that phase-1 discovery found alive. Unprivileged
// invocation only: -sT connect scans, no OS detection unless running as
// root. Absence of nmap disables the source, never fails a scan.
package nmapscan

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
)

// chunkSize bounds how many hosts go into a single nmap process. Large
// batches make many hosts contend for nmap's host parallelism and trip the
// network's RST rate-limiting, so slow/filtered hosts hit the host-timeout
// and report zero ports. Smaller batches scan each host reliably; chunks run
// sequentially within the source's own time budget.
const chunkSize = 12

// homelabPorts is a curated set covering the services that actually run in a
// home lab. Scanning these (instead of nmap's default 1000) keeps -sV
// version detection fast enough to finish within the host timeout — the full
// 1000-port + version scan made firewalled hosts (gateways, etc.) time out
// and report zero ports. Covers ssh/web/admin UIs, file/print, databases,
// message brokers, media, monitoring, container/orchestration, AI servers
// (Ollama 11434), and home-automation.
const homelabPorts = "21,22,23,25,53,80,81,88,111,135,139,143,161,389,443,445," +
	"515,548,554,587,623,631,873,902,993,1080,1099,1194,1234,1400,1433,1521,1883," +
	"2049,2082,2083,2086,2087,2095,2096,2375,2376,3000,3128,3306,3389,4000,4444," +
	"5000,5001,5006,5060,5201,5353,5432,5550,5601,5683,5900,5901,6379,7000,7070," +
	"8000,8006,8008,8009,8043,8080,8081,8086,8089,8096,8118,8123,8200,8443,8444," +
	"8554,8765,8888,8920,9000,9090,9091,9100,9117,9200,9443,9981,10000,11434," +
	"19999,22000,25565,32400,49152,51413,51820,62078"

type Source struct {
	BinPath string // resolved nmap path
}

// New returns the source, or nil if nmap is not on PATH.
func New() *Source {
	path, err := exec.LookPath("nmap")
	if err != nil {
		return nil
	}
	return &Source{BinPath: path}
}

// Available reports whether nmap is installed.
func Available() bool { return New() != nil }

func (s *Source) Name() string { return model.SourceNmap }

func (s *Source) Collect(ctx context.Context, t discover.Target) ([]model.Observation, error) {
	if len(t.LiveIPs) == 0 {
		return nil, nil
	}
	var out []model.Observation
	for chunk := range chunks(t.LiveIPs, chunkSize) {
		obs, err := s.scanChunk(ctx, chunk)
		if err != nil {
			return out, err
		}
		out = append(out, obs...)
	}
	return out, nil
}

func (s *Source) scanChunk(ctx context.Context, ips []netip.Addr) ([]model.Observation, error) {
	args := []string{
		// -Pn: targets are already known alive from phase 1; nmap's own
		// TCP host discovery would wrongly mark ICMP-only devices down.
		"-Pn", "-sT", "-sV", "--version-light", "-T4", "--open",
		"-p", homelabPorts,
		"--max-retries", "2",
		"--host-timeout", "120s",
		"-oX", "-",
	}
	if os.Geteuid() == 0 {
		args = append(args, "-O", "--osscan-limit")
	}
	for _, ip := range ips {
		args = append(args, ip.String())
	}
	cmd := exec.CommandContext(ctx, s.BinPath, args...)
	cmd.Stderr = nil
	xmlOut, err := cmd.Output()
	if err != nil {
		// nmap exits non-zero on some partial failures but still emits XML.
		if len(xmlOut) == 0 {
			return nil, fmt.Errorf("nmap: %w", err)
		}
	}
	return ParseXML(xmlOut, time.Now())
}

func chunks(ips []netip.Addr, n int) func(func([]netip.Addr) bool) {
	return func(yield func([]netip.Addr) bool) {
		for i := 0; i < len(ips); i += n {
			end := min(i+n, len(ips))
			if !yield(ips[i:end]) {
				return
			}
		}
	}
}
