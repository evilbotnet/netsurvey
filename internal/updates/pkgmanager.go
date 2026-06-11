// Package updates runs OS package updates across credentialed hosts over
// SSH, with dry-run, concurrency limits and per-host logging.
package updates

import "strings"

// PkgManager abstracts apt vs dnf command construction and output parsing.
type PkgManager interface {
	Name() string
	RefreshCmd() string
	DryRunCmd() string
	UpgradeCmd() string
	// SuccessExit reports whether an exit code counts as success for the
	// dry-run command (dnf check-update exits 100 when updates exist).
	DryRunSuccess(code int) bool
	ParsePending(out string) int
}

func For(name string) PkgManager {
	switch name {
	case "apt":
		return apt{}
	case "dnf":
		return dnf{}
	default:
		return nil
	}
}

// --- apt ---

type apt struct{}

func (apt) Name() string       { return "apt" }
func (apt) RefreshCmd() string { return "sudo -n apt-get update" }
func (apt) DryRunCmd() string {
	return "sudo -n apt-get -s -o Debug::NoLocking=true upgrade"
}
func (apt) UpgradeCmd() string {
	return `sudo -n DEBIAN_FRONTEND=noninteractive apt-get -y ` +
		`-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade`
}
func (apt) DryRunSuccess(code int) bool { return code == 0 }
func (apt) ParsePending(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Inst ") {
			n++
		}
	}
	return n
}

// --- dnf ---

type dnf struct{}

func (dnf) Name() string       { return "dnf" }
func (dnf) RefreshCmd() string { return "sudo -n dnf -q makecache" }
func (dnf) DryRunCmd() string  { return "sudo -n dnf -q check-update" }
func (dnf) UpgradeCmd() string { return "sudo -n dnf -y upgrade" }

// dnf check-update exits 100 when updates are available, 0 when none.
func (dnf) DryRunSuccess(code int) bool { return code == 0 || code == 100 }
func (dnf) ParsePending(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// The "Obsoleting Packages" section lists rows that aren't pending
		// upgrades; stop counting once it begins.
		if strings.HasPrefix(line, "Obsoleting") {
			break
		}
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Security:") {
			continue
		}
		// Package rows look like "name.arch  version  repo".
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.Contains(fields[0], ".") {
			n++
		}
	}
	return n
}
