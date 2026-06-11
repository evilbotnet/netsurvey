// Package cli implements the netsurvey subcommands.
package cli

import (
	"fmt"
	"os"
	"path/filepath"
)

var version = "0.1.0-dev"

const usage = `netsurvey — home-lab network survey & inventory

Usage:
  netsurvey scan      [--full] [--no-nmap] [--subnet CIDR] [--json]
  netsurvey list      [--filter TEXT] [--json]
  netsurvey serve     [--listen ADDR] [--scan-interval DUR]
  netsurvey bootstrap <user@host> [--install-sudoers] [--forget]
  netsurvey update    --hosts a,b | --all-managed [--dry-run|--apply] [--parallel N]
  netsurvey exec      <device|ip> <command...>
  netsurvey secret    set|get|ls|rm [--device NAME] <label>
  netsurvey version

Global flags (before the subcommand or via env):
  --data-dir DIR   data directory (default ~/.local/share/netsurvey,
                   or $NETSURVEY_DATA_DIR)
`

// Run dispatches a subcommand.
func Run(args []string) error {
	dataDir := defaultDataDir()

	// Allow --data-dir before the subcommand.
	for len(args) >= 2 && args[0] == "--data-dir" {
		dataDir = args[1]
		args = args[2:]
	}

	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "scan":
		return cmdScan(dataDir, rest)
	case "list":
		return cmdList(dataDir, rest)
	case "serve":
		return cmdServe(dataDir, rest)
	case "bootstrap":
		return cmdBootstrap(dataDir, rest)
	case "update":
		return cmdUpdate(dataDir, rest)
	case "exec":
		return cmdExec(dataDir, rest)
	case "secret":
		return cmdSecret(dataDir, rest)
	case "version":
		fmt.Println("netsurvey", version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func defaultDataDir() string {
	if d := os.Getenv("NETSURVEY_DATA_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".netsurvey"
	}
	return filepath.Join(home, ".local", "share", "netsurvey")
}
