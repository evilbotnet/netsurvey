package cli

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/scan"
	"github.com/evilbotnet/netsurvey/internal/store"
	"github.com/evilbotnet/netsurvey/internal/web"
)

func cmdServe(dataDir string, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8472", "listen address")
	interval := fs.Duration("scan-interval", 30*time.Minute, "periodic quick-scan interval (0 disables)")
	subnet := fs.String("subnet", "", "CIDR to sweep (default: auto-detect)")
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

	if err := guardLANBind(st, *listen); err != nil {
		return err
	}

	runner, err := buildRunner(st, dataDir, true)
	if err != nil {
		return err
	}

	srv, err := web.New(st, runner, subnets)
	if err != nil {
		return err
	}
	srv.Listen = *listen
	srv.DataDir = dataDir

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Periodic quick scans while serving.
	if *interval > 0 {
		go func() {
			ticker := time.NewTicker(*interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := runner.Run(ctx, scan.Options{Kind: "quick", Subnets: subnets}); err != nil {
						log.Printf("scheduled scan: %v", err)
					}
				}
			}
		}()
	}

	httpSrv := &http.Server{Addr: *listen, Handler: srv.Handler()}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpSrv.Shutdown(shutdownCtx)
	}()

	log.Printf("netsurvey serving on http://%s (data: %s)", *listen, dataDir)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// guardLANBind refuses to expose the UI beyond localhost unless a UI
// password has already been set. On localhost the first visit sets it.
func guardLANBind(st *store.Store, listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("bad --listen %q: %w", listen, err)
	}
	if host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost") {
		return nil
	}
	if h, _ := st.Setting("ui_password_hash"); h != "" {
		return nil
	}
	return fmt.Errorf("refusing to bind %q without a UI password set.\n"+
		"  Start once on localhost (netsurvey serve), set a password in the browser,\n"+
		"  then re-run with --listen %s.", listen, listen)
}
