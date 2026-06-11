package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/remoteexec"
	"github.com/evilbotnet/netsurvey/internal/store"
)

func cmdExec(dataDir string, args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: netsurvey exec <device-name|ip> <command...>")
	}
	target := fs.Arg(0)
	command := strings.Join(fs.Args()[1:], " ")

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	dev, err := findDeviceForExec(st, target)
	if err != nil {
		return err
	}
	if dev.SSHUser == "" {
		return fmt.Errorf("device %q has no SSH user — bootstrap it first", target)
	}
	if len(dev.IPs) == 0 {
		return fmt.Errorf("device %q has no current IP — run a scan first", target)
	}

	runID, err := st.CreateCommandRun(dev.ID, command, "cli")
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	res := remoteexec.Run(ctx, dataDir, dev.IPs[0], dev.SSHPort, dev.SSHUser, command, remoteexec.DefaultTimeout)
	st.FinishCommandRun(runID, res.Status, res.ExitCode, res.Output)

	fmt.Print(res.Output)
	if res.Output != "" && !strings.HasSuffix(res.Output, "\n") {
		fmt.Println()
	}
	if res.Status != "ok" {
		return fmt.Errorf("command %s (exit %d)", res.Status, res.ExitCode)
	}
	return nil
}

func findDeviceForExec(st *store.Store, target string) (*model.Device, error) {
	devices, err := st.ListDevices(store.ListFilter{IncludeEphemeral: true})
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if strings.EqualFold(d.EffectiveName(), target) {
			return d, nil
		}
		for _, ip := range d.IPs {
			if ip == target {
				return d, nil
			}
		}
	}
	return nil, fmt.Errorf("no device named %q (try `netsurvey list`)", target)
}
