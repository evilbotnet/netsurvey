package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"

	"github.com/evilbotnet/netsurvey/internal/config"
	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/discover/arpcache"
	"github.com/evilbotnet/netsurvey/internal/discover/mdns"
	"github.com/evilbotnet/netsurvey/internal/discover/nmapscan"
	"github.com/evilbotnet/netsurvey/internal/discover/pingsweep"
	"github.com/evilbotnet/netsurvey/internal/discover/sshfacts"
	"github.com/evilbotnet/netsurvey/internal/discover/unifi"
	"github.com/evilbotnet/netsurvey/internal/scan"
	"github.com/evilbotnet/netsurvey/internal/store"
)

func cmdScan(dataDir string, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	full := fs.Bool("full", false, "include nmap port/service enrichment")
	noNmap := fs.Bool("no-nmap", false, "skip nmap even on full scans")
	subnet := fs.String("subnet", "", "CIDR to sweep (default: auto-detect)")
	asJSON := fs.Bool("json", false, "print scan summary as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var subnets []netip.Prefix
	if *subnet != "" {
		p, err := netip.ParsePrefix(*subnet)
		if err != nil {
			return fmt.Errorf("bad --subnet: %w", err)
		}
		subnets = append(subnets, p)
	}

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	runner, err := buildRunner(st, dataDir, *full && !*noNmap)
	if err != nil {
		return err
	}

	kind := "quick"
	if *full {
		kind = "full"
	}
	if !*asJSON {
		fmt.Fprintf(os.Stderr, "scanning (%s)...\n", kind)
	}
	status, err := runner.Run(ctx, scan.Options{Kind: kind, Subnets: subnets})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}

	for _, s := range status.Sources {
		line := fmt.Sprintf("  %-8s %-8s %d hosts", s.Name, s.State, s.Count)
		if s.Error != "" {
			line += "  (" + s.Error + ")"
		}
		fmt.Fprintln(os.Stderr, line)
	}
	fmt.Fprintf(os.Stderr, "scan #%d %s in %s\n\n", status.ScanID, status.Result,
		status.FinishedAt.Sub(status.StartedAt).Round(1e8))

	return printDevices(st, "", false)
}

// buildRunner wires the discovery sources. The SSH enrichment source is
// added in M5.
func buildRunner(st *store.Store, dataDir string, withNmap bool) (*scan.Runner, error) {
	parallel := []discover.Source{mdns.New()}
	if uc := unifiClient(st, dataDir); uc != nil {
		parallel = append(parallel, uc)
	}
	r := &scan.Runner{
		Store:    st,
		Sweep:    pingsweep.New(),
		ARP:      arpcache.New(),
		Parallel: parallel,
	}
	if withNmap {
		if src := nmapscan.New(); src != nil {
			r.Enrich = append(r.Enrich, src)
		} else {
			fmt.Fprintln(os.Stderr, "note: nmap not found on PATH — port/service detection skipped")
		}
	}
	// SSH enrichment for any device with a curated ssh_user.
	if src, err := sshfacts.New(st, dataDir); err == nil {
		r.Enrich = append(r.Enrich, src)
	} else {
		fmt.Fprintf(os.Stderr, "note: ssh enrichment disabled: %v\n", err)
	}
	return r, nil
}

// unifiClient builds a UniFi source from stored settings + config file, or
// nil if no API key is configured. Settings (DB) win over the config file.
func unifiClient(st *store.Store, dataDir string) discover.Source {
	cfg, _ := config.Load(dataDir)
	baseURL, _ := st.Setting("unifi_base_url")
	apiKey, _ := st.Setting("unifi_api_key")
	site, _ := st.Setting("unifi_site")
	if baseURL == "" {
		baseURL = cfg.UniFi.BaseURL
	}
	if apiKey == "" {
		apiKey = cfg.UniFi.APIKey
	}
	if site == "" {
		site = cfg.UniFi.Site
	}
	if baseURL == "" || apiKey == "" {
		return nil
	}
	return unifi.New(baseURL, apiKey, site)
}
