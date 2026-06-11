package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/evilbotnet/netsurvey/internal/sshx"
	"github.com/evilbotnet/netsurvey/internal/store"
)

func cmdBootstrap(dataDir string, args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	installSudoers := fs.Bool("install-sudoers", false, "also install the update-runner sudoers drop-in")
	forget := fs.Bool("forget", false, "remove the host's recorded SSH host key (after reinstall)")
	port := fs.Int("port", 22, "ssh port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: netsurvey bootstrap [--install-sudoers] [--forget] <user@host>")
	}
	user, host := splitUserHost(fs.Arg(0))
	if host == "" {
		return fmt.Errorf("expected user@host, got %q", fs.Arg(0))
	}

	if *forget {
		if err := sshx.ForgetHost(dataDir, host); err != nil {
			return err
		}
		fmt.Printf("forgot host key for %s\n", host)
		return nil
	}

	signer, pubLine, err := sshx.EnsureKey(dataDir)
	if err != nil {
		return err
	}

	fmt.Printf("Password for %s@%s: ", user, host)
	pwBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return err
	}
	password := string(pwBytes)

	// Connect with password auth; TOFU-confirm the host key interactively.
	client, err := sshx.Dial(sshx.Config{
		DataDir: dataDir, Host: host, Port: *port, User: user,
		Auth:         []ssh.AuthMethod{ssh.Password(password)},
		AllowNewHost: true,
	})
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer client.Close()

	// Append our key idempotently.
	installCmd := fmt.Sprintf(
		`mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && `+
			`grep -qF %q ~/.ssh/authorized_keys || echo %q >> ~/.ssh/authorized_keys && `+
			`chmod 600 ~/.ssh/authorized_keys && echo OK`,
		strings.TrimSpace(pubLine), strings.TrimSpace(pubLine))
	out, err := sshx.Run(context.Background(), client, installCmd)
	if err != nil {
		return fmt.Errorf("install key: %w (%s)", err, strings.TrimSpace(out))
	}

	if *installSudoers {
		if err := installSudoersDropIn(client, user); err != nil {
			fmt.Printf("warning: sudoers install failed: %v\n", err)
			fmt.Print(sudoersInstructions(user))
		} else {
			fmt.Println("installed /etc/sudoers.d/netsurvey-homelab-ops")
		}
	}
	client.Close()

	// Verify key-only login works.
	verify, err := sshx.Dial(sshx.Config{
		DataDir: dataDir, Host: host, Port: *port, User: user, Signer: signer,
	})
	if err != nil {
		return fmt.Errorf("key verification failed: %w", err)
	}
	verify.Close()
	fmt.Printf("✓ key installed and verified on %s@%s\n", user, host)

	// Record ssh_user on the matching device, if discovered.
	if err := markDeviceSSH(dataDir, host, user, *port); err != nil {
		fmt.Printf("note: %v (run a scan, then set ssh user in the UI)\n", err)
	}

	if !*installSudoers {
		fmt.Print("\nTo enable the update runner, install the sudoers rule:\n")
		fmt.Print(sudoersInstructions(user))
	}
	return nil
}

func splitUserHost(s string) (user, host string) {
	if i := strings.IndexByte(s, '@'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "root", s
}

// markDeviceSSH sets ssh_user/port and update_managed on the device whose
// current IP matches host (when host is an IP).
func markDeviceSSH(dataDir, host, user string, port int) error {
	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	devices, err := st.ListDevices(store.ListFilter{IncludeEphemeral: true})
	if err != nil {
		return err
	}
	for _, d := range devices {
		for _, ip := range d.IPs {
			if ip == host {
				return st.UpdateCurated(d.ID, d.Name, d.Category, d.Location, d.Owner, d.Notes,
					orDefault(d.PresenceMode, "always-on"), user, port, true)
			}
		}
	}
	return fmt.Errorf("no scanned device has IP %s", host)
}

func orDefault(v, def string) string {
	if v == "" || v == "unknown" {
		return def
	}
	return v
}

func installSudoersDropIn(client *ssh.Client, user string) error {
	content := sudoersContent(user)
	cmd := fmt.Sprintf(
		`echo %q | sudo tee /etc/sudoers.d/netsurvey-homelab-ops >/dev/null && `+
			`sudo chmod 440 /etc/sudoers.d/netsurvey-homelab-ops && `+
			`sudo visudo -cf /etc/sudoers.d/netsurvey-homelab-ops`,
		content)
	out, err := sshx.Run(context.Background(), client, cmd)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func sudoersContent(user string) string {
	return user + " ALL=(root) NOPASSWD: " + strings.Join([]string{
		"/usr/bin/apt-get update",
		"/usr/bin/apt-get -s upgrade",
		`/usr/bin/apt-get -y -o Dpkg\:\:Options\:\:=--force-confdef -o Dpkg\:\:Options\:\:=--force-confold upgrade`,
		"/usr/bin/dnf check-update",
		"/usr/bin/dnf -y upgrade",
	}, ", ")
}

func sudoersInstructions(user string) string {
	return "  On the host, run (as root):\n" +
		"    cat >/etc/sudoers.d/netsurvey-homelab-ops <<'EOF'\n" +
		"    " + sudoersContent(user) + "\n" +
		"    EOF\n" +
		"    chmod 440 /etc/sudoers.d/netsurvey-homelab-ops\n" +
		"    visudo -cf /etc/sudoers.d/netsurvey-homelab-ops\n" +
		"  Or re-run bootstrap with --install-sudoers.\n"
}

var _ = strconv.Itoa
