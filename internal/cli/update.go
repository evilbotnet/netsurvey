package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/evilbotnet/netsurvey/internal/store"
	"github.com/evilbotnet/netsurvey/internal/updates"
)

func cmdUpdate(dataDir string, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	hosts := fs.String("hosts", "", "comma-separated device names/IPs to update")
	allManaged := fs.Bool("all-managed", false, "update every update-managed host")
	dryRun := fs.Bool("dry-run", false, "refresh + simulate only (default unless --apply)")
	apply := fs.Bool("apply", false, "actually apply upgrades")
	parallel := fs.Int("parallel", 3, "max concurrent hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hosts == "" && !*allManaged {
		return fmt.Errorf("specify --hosts a,b or --all-managed")
	}
	dry := !*apply || *dryRun

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	managed, err := st.ManagedDevices()
	if err != nil {
		return err
	}
	targets := selectTargets(managed, *hosts, *allManaged)
	if len(targets) == 0 {
		return fmt.Errorf("no matching update-managed hosts (bootstrap them and set update_managed first)")
	}

	runner, err := updates.New(st, dataDir, *parallel)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	mode := "DRY-RUN"
	if !dry {
		mode = "APPLY"
	}
	fmt.Fprintf(os.Stderr, "[%s] updating %d host(s), %d at a time...\n", mode, len(targets), *parallel)
	runID, err := runner.Run(ctx, targets, dry, "cli")
	if err != nil {
		return err
	}

	_, hostsResult, err := st.GetUpdateRun(runID)
	if err != nil {
		return err
	}
	anyFailed := false
	for _, h := range hostsResult {
		fmt.Printf("\n=== %s [%s] ===\n", h.DeviceName, h.Status)
		fmt.Println(strings.TrimSpace(h.Log))
		if h.Status == "failed" {
			anyFailed = true
		}
	}
	if anyFailed {
		return fmt.Errorf("one or more hosts failed")
	}
	return nil
}

func selectTargets(managed []store.ManagedDevice, hostsCSV string, all bool) []store.ManagedDevice {
	if all {
		return managed
	}
	want := map[string]bool{}
	for _, h := range strings.Split(hostsCSV, ",") {
		if h = strings.TrimSpace(h); h != "" {
			want[strings.ToLower(h)] = true
		}
	}
	var out []store.ManagedDevice
	for _, d := range managed {
		if want[strings.ToLower(d.Name)] || want[d.IP] {
			out = append(out, d)
		}
	}
	return out
}
