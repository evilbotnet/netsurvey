package updates

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/errgroup"

	"github.com/evilbotnet/netsurvey/internal/sshx"
	"github.com/evilbotnet/netsurvey/internal/store"
)

// hostTimeout bounds a single host's whole update sequence.
const hostTimeout = 30 * time.Minute

type Runner struct {
	Store   *store.Store
	DataDir string
	Signer  ssh.Signer
	Parallel int
}

// New builds a runner using the managed homelab-ops key.
func New(st *store.Store, dataDir string, parallel int) (*Runner, error) {
	signer, _, err := sshx.EnsureKey(dataDir)
	if err != nil {
		return nil, err
	}
	if parallel < 1 {
		parallel = 3
	}
	return &Runner{Store: st, DataDir: dataDir, Signer: signer, Parallel: parallel}, nil
}

// Run creates a run row and executes it. Used by the CLI (synchronous).
func (r *Runner) Run(ctx context.Context, devices []store.ManagedDevice, dryRun bool, initiatedBy string) (int64, error) {
	ids := make([]int64, len(devices))
	for i, d := range devices {
		ids[i] = d.ID
	}
	runID, err := r.Store.CreateUpdateRun(dryRun, initiatedBy, ids)
	if err != nil {
		return 0, err
	}
	r.Execute(ctx, runID, devices, dryRun)
	return runID, nil
}

// Execute runs updates for an already-created run id. The web handler
// pre-creates the run (to redirect immediately) then calls this in the
// background. dryRun runs only refresh + simulate. Per-host failures are
// isolated; progress is persisted for live tailing.
func (r *Runner) Execute(ctx context.Context, runID int64, devices []store.ManagedDevice, dryRun bool) {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(r.Parallel)
	for _, d := range devices {
		g.Go(func() error {
			r.runHost(gctx, runID, d, dryRun)
			return nil // never abort siblings
		})
	}
	g.Wait()
	r.Store.FinishUpdateRun(runID)
}

func (r *Runner) runHost(ctx context.Context, runID int64, d store.ManagedDevice, dryRun bool) {
	r.Store.SetUpdateHostStatus(runID, d.ID, "running")
	log := func(format string, args ...any) {
		r.Store.AppendUpdateLog(runID, d.ID, fmt.Sprintf(format, args...))
	}

	pm := For(d.PkgManager)
	if pm == nil {
		log("no known package manager (pkg_manager=%q). Run a scan with this host SSH-enrolled first.\n", d.PkgManager)
		r.Store.FinishUpdateHost(runID, d.ID, "skipped", 0)
		return
	}
	if d.IP == "" {
		log("no current IP for host; skipping\n")
		r.Store.FinishUpdateHost(runID, d.ID, "skipped", 0)
		return
	}

	hctx, cancel := context.WithTimeout(ctx, hostTimeout)
	defer cancel()

	client, err := sshx.Dial(sshx.Config{
		DataDir: r.DataDir, Host: d.IP, Port: d.SSHPort, User: d.SSHUser,
		Signer: r.Signer, Timeout: 10 * time.Second,
	})
	if err != nil {
		log("connect failed: %v\n", err)
		r.Store.FinishUpdateHost(runID, d.ID, "failed", -1)
		return
	}
	defer client.Close()

	steps := []struct {
		label   string
		cmd     string
		success func(int) bool
	}{
		{"refresh", pm.RefreshCmd(), func(c int) bool { return c == 0 }},
		{"check", pm.DryRunCmd(), pm.DryRunSuccess},
	}
	if !dryRun {
		steps = append(steps, struct {
			label   string
			cmd     string
			success func(int) bool
		}{"upgrade", pm.UpgradeCmd(), func(c int) bool { return c == 0 }})
	}

	for _, step := range steps {
		log("\n$ %s\n", step.cmd)
		out, code := runStep(hctx, client, step.cmd)
		log("%s", out)
		if hint := sudoHint(out); hint != "" {
			log("\n%s\n", hint)
		}
		if !step.success(code) {
			log("\n[%s exited %d]\n", step.label, code)
			r.Store.FinishUpdateHost(runID, d.ID, "failed", code)
			return
		}
		if step.label == "check" {
			n := pm.ParsePending(out)
			log("\n[%d package(s) pending]\n", n)
		}
	}

	status := "ok"
	if dryRun {
		log("\n[dry-run complete — no changes applied]\n")
	} else {
		log("\n[upgrade complete]\n")
	}
	r.Store.FinishUpdateHost(runID, d.ID, status, 0)
}

// runStep runs a command and returns combined output plus exit code.
func runStep(ctx context.Context, client *ssh.Client, cmd string) (string, int) {
	out, err := sshx.Run(ctx, client, cmd)
	if err == nil {
		return out, 0
	}
	if exitErr, ok := err.(*ssh.ExitError); ok {
		return out, exitErr.ExitStatus()
	}
	return out + "\n" + err.Error(), -1
}

// sudoHint surfaces a clearer message when sudoers isn't configured.
func sudoHint(out string) string {
	if strings.Contains(out, "a password is required") || strings.Contains(out, "sudo: a terminal is required") {
		return "→ passwordless sudo isn't set up. Re-run bootstrap with --install-sudoers, " +
			"or add the sudoers.d rule shown by bootstrap."
	}
	return ""
}
