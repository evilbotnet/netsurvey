package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/evilbotnet/netsurvey/internal/secrets"
	"github.com/evilbotnet/netsurvey/internal/store"
)

const secretVerifyKey = "secret_verify"

func cmdSecret(dataDir string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: netsurvey secret set|get|ls|rm [--device NAME] <label>")
	}
	sub, rest := args[0], args[1:]

	fs := flag.NewFlagSet("secret", flag.ContinueOnError)
	device := fs.String("device", "", "device name/IP (omit for a global secret)")
	username := fs.String("user", "", "username to store with the secret (set only)")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	deviceID, err := resolveDeviceID(st, *device)
	if err != nil {
		return err
	}

	switch sub {
	case "ls":
		return secretList(st, deviceID)
	case "set":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: netsurvey secret set [--device X] [--user U] <label>")
		}
		return secretSet(st, deviceID, fs.Arg(0), *username)
	case "get":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: netsurvey secret get [--device X] <label>")
		}
		return secretGet(st, deviceID, fs.Arg(0))
	case "rm":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: netsurvey secret rm [--device X] <label>")
		}
		return secretRm(st, deviceID, fs.Arg(0))
	default:
		return fmt.Errorf("unknown secret subcommand %q", sub)
	}
}

func resolveDeviceID(st *store.Store, name string) (int64, error) {
	if name == "" {
		return 0, nil
	}
	devices, err := st.ListDevices(store.ListFilter{IncludeEphemeral: true})
	if err != nil {
		return 0, err
	}
	for _, d := range devices {
		if strings.EqualFold(d.EffectiveName(), name) {
			return d.ID, nil
		}
		for _, ip := range d.IPs {
			if ip == name {
				return d.ID, nil
			}
		}
	}
	return 0, fmt.Errorf("no device named %q", name)
}

// unlockCLI prompts for the passphrase and validates/initializes the store.
func unlockCLI(st *store.Store) (*secrets.Unlocked, error) {
	fmt.Fprint(os.Stderr, "Secret store passphrase: ")
	pwBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	u, err := secrets.Unlock(string(pwBytes))
	if err != nil {
		return nil, err
	}
	verify, _ := st.Setting(secretVerifyKey)
	if verify == "" {
		ct, err := u.Encrypt(secrets.VerifyToken)
		if err != nil {
			return nil, err
		}
		if err := st.SetSetting(secretVerifyKey, string(ct)); err != nil {
			return nil, err
		}
		return u, nil
	}
	got, err := u.Decrypt([]byte(verify))
	if err != nil || got != secrets.VerifyToken {
		return nil, fmt.Errorf("wrong passphrase")
	}
	return u, nil
}

func secretList(st *store.Store, deviceID int64) error {
	entries, err := st.ListSecrets(deviceID)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LABEL\tUSERNAME\tUPDATED")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\n", e.Label, e.Username, e.UpdatedAt.Format("2006-01-02"))
	}
	w.Flush()
	fmt.Printf("\n%d secrets\n", len(entries))
	return nil
}

func secretSet(st *store.Store, deviceID int64, label, username string) error {
	u, err := unlockCLI(st)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, "Secret value: ")
	valBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	ct, err := u.Encrypt(string(valBytes))
	if err != nil {
		return err
	}
	if err := st.PutSecret(deviceID, label, username, ct); err != nil {
		return err
	}
	fmt.Printf("stored secret %q\n", label)
	return nil
}

func secretGet(st *store.Store, deviceID int64, label string) error {
	entries, err := st.ListSecrets(deviceID)
	if err != nil {
		return err
	}
	var target *store.SecretEntry
	for i := range entries {
		if entries[i].Label == label {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("no secret %q", label)
	}
	u, err := unlockCLI(st)
	if err != nil {
		return err
	}
	val, err := u.Decrypt(target.Ciphertext)
	if err != nil {
		return err
	}
	fmt.Println(val)
	return nil
}

func secretRm(st *store.Store, deviceID int64, label string) error {
	entries, err := st.ListSecrets(deviceID)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Label == label {
			return st.DeleteSecret(e.ID)
		}
	}
	return fmt.Errorf("no secret %q", label)
}
