// Package remoteexec runs a single ad-hoc command on a bootstrapped host
// over SSH using the managed homelab-ops key, capturing output and exit
// status. It is deliberately bounded (per-command timeout) and every run is
// recorded by the caller in the store for audit.
package remoteexec

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evilbotnet/netsurvey/internal/sshx"
)

// DefaultTimeout bounds a single ad-hoc command.
const DefaultTimeout = 60 * time.Second

// Preset is a one-click safe command offered in the UI.
type Preset struct {
	Label string
	Cmd   string
}

// Presets are read-only / non-destructive diagnostics. The arbitrary box
// covers everything else; these are just convenience.
var Presets = []Preset{
	{"uptime", "uptime"},
	{"disk", "df -h"},
	{"memory", "free -h 2>/dev/null || vm_stat"},
	{"top procs", "ps -eo pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -12"},
	{"docker ps", "docker ps --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}' 2>/dev/null || echo 'no docker'"},
	{"failed units", "systemctl --failed --no-pager 2>/dev/null || echo 'no systemd'"},
	{"journal tail", "journalctl -n 40 --no-pager 2>/dev/null || dmesg | tail -40"},
	{"listening", "ss -tlnp 2>/dev/null || netstat -tln"},
	{"ip addr", "ip -br a 2>/dev/null || ifconfig"},
	{"last reboot", "who -b 2>/dev/null; uptime -s 2>/dev/null"},
}

// Result is the outcome of a command run.
type Result struct {
	Status   string // ok|failed|timeout|error
	ExitCode int
	Output   string
}

// Run dials the host with the managed key and executes command, bounded by
// timeout. Connection/auth failures return status "error"; a non-zero exit
// is "failed"; a clean exit is "ok".
func Run(ctx context.Context, dataDir, host string, port int, user, command string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	signer, _, err := sshx.EnsureKey(dataDir)
	if err != nil {
		return Result{Status: "error", ExitCode: -1, Output: "key error: " + err.Error()}
	}
	client, err := sshx.Dial(sshx.Config{
		DataDir: dataDir, Host: host, Port: port, User: user,
		Signer: signer, Timeout: 10 * time.Second,
	})
	if err != nil {
		return Result{Status: "error", ExitCode: -1, Output: "connect failed: " + err.Error()}
	}
	defer client.Close()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := sshx.Run(cctx, client, command)
	if err == nil {
		return Result{Status: "ok", ExitCode: 0, Output: out}
	}
	if cctx.Err() == context.DeadlineExceeded {
		return Result{Status: "timeout", ExitCode: -1, Output: out + fmt.Sprintf("\n[timed out after %s]", timeout)}
	}
	if exitErr, ok := err.(*ssh.ExitError); ok {
		return Result{Status: "failed", ExitCode: exitErr.ExitStatus(), Output: out}
	}
	return Result{Status: "error", ExitCode: -1, Output: out + "\n" + err.Error()}
}
