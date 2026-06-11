package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/evilbotnet/netsurvey/internal/store"
)

func cmdList(dataDir string, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	filter := fs.String("filter", "", "substring filter on name/host/vendor/mac/ip/tag")
	asJSON := fs.Bool("json", false, "output JSON")
	all := fs.Bool("all", false, "include ephemeral (randomized-MAC) devices")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	if *asJSON {
		devices, err := st.ListDevices(store.ListFilter{Search: *filter, IncludeEphemeral: *all})
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(devices)
	}
	return printDevices(st, *filter, *all)
}

func printDevices(st *store.Store, filter string, includeEphemeral bool) error {
	devices, err := st.ListDevices(store.ListFilter{Search: filter, IncludeEphemeral: includeEphemeral})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tIP\tMAC\tVENDOR\tTYPE\tLAST SEEN\tTAGS")
	for _, d := range devices {
		ip, mac := "", ""
		if len(d.IPs) > 0 {
			ip = d.IPs[0]
		}
		if len(d.Interfaces) > 0 {
			mac = d.Interfaces[0].MAC
		}
		devType := d.Category
		if devType == "" {
			devType = d.DiscDevType
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			d.ID, trunc(d.EffectiveName(), 28), ip, mac, trunc(d.DiscVendor, 24),
			devType, humanAge(d.LastSeen), strings.Join(d.Tags, ","))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("\n%d devices\n", len(devices))
	return nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func humanAge(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
