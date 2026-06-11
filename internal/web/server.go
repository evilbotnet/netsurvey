// Package web serves the embedded UI. Handlers are thin orchestration over
// the store and the scan runner.
package web

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/scan"
	"github.com/evilbotnet/netsurvey/internal/store"
)

type Server struct {
	Store    *store.Store
	Runner   *scan.Runner
	Subnets  []netip.Prefix // explicit override; auto-detected when empty
	Listen   string         // listen address, for display on settings
	DataDir  string

	render   *renderer
	mux      *http.ServeMux
	sessions *sessionStore
}

func New(st *store.Store, runner *scan.Runner, subnets []netip.Prefix) (*Server, error) {
	r, err := newRenderer()
	if err != nil {
		return nil, err
	}
	s := &Server{Store: st, Runner: runner, Subnets: subnets, render: r, sessions: newSessionStore()}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.FileServerFS(staticFS))
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /devices", s.handleDevices)
	mux.HandleFunc("GET /devices/rows", s.handleDeviceRows)
	mux.HandleFunc("GET /devices/{id}", s.handleDeviceDetail)
	mux.HandleFunc("POST /devices/{id}", s.handleDeviceSave)
	mux.HandleFunc("POST /scan", s.handleScanStart)
	mux.HandleFunc("GET /scan/status", s.handleScanStatus)
	mux.HandleFunc("GET /scans", s.handleScans)
	mux.HandleFunc("GET /updates", s.handleUpdates)
	mux.HandleFunc("POST /updates/run", s.handleUpdateRun)
	mux.HandleFunc("GET /updates/runs/{id}", s.handleUpdateRunView)
	mux.HandleFunc("GET /updates/runs/{id}/body", s.handleUpdateRunBody)
	mux.HandleFunc("GET /settings", s.handleSettings)
	mux.HandleFunc("POST /settings/unifi", s.handleUniFiSave)
	mux.HandleFunc("POST /secrets/unlock", s.handleSecretUnlock)
	mux.HandleFunc("POST /secrets/lock", s.handleSecretLock)
	mux.HandleFunc("POST /devices/{id}/secrets", s.handleSecretSave)
	mux.HandleFunc("GET /devices/{id}/secrets/{sid}/reveal", s.handleSecretReveal)
	mux.HandleFunc("POST /devices/{id}/secrets/{sid}/delete", s.handleSecretDelete)
	mux.HandleFunc("POST /devices/{id}/exec", s.handleExec)
	mux.HandleFunc("GET /login", s.handleLoginForm)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /logout", s.handleLogout)
	s.mux = mux
}

func (s *Server) Handler() http.Handler {
	return logMiddleware(s.authMiddleware(s.csrfMiddleware(s.mux)))
}

// csrfMiddleware rejects mutating requests whose CSRF token doesn't match
// the session. Login/logout are exempt (no session yet); SameSite=Strict is
// the primary defense, this is belt-and-suspenders for the SSH/update routes.
func (s *Server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path == "/login" || r.URL.Path == "/logout" {
			next.ServeHTTP(w, r)
			return
		}
		sess := s.currentSession(r)
		if sess == nil {
			http.Error(w, "no session", http.StatusForbidden)
			return
		}
		token := r.Header.Get("X-CSRF-Token")
		if token == "" {
			token = r.FormValue("csrf")
		}
		if token != sess.csrf {
			http.Error(w, "bad csrf token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if !strings.HasPrefix(r.URL.Path, "/static/") && r.URL.Path != "/scan/status" {
			log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}

// base carries fields every page needs.
type base struct {
	Active  string
	Subnets string
	CSRF    string
}

func (s *Server) base(r *http.Request, active string) base {
	subnets := s.Subnets
	if len(subnets) == 0 {
		subnets = discover.DetectSubnets()
	}
	parts := make([]string, len(subnets))
	for i, p := range subnets {
		parts[i] = p.String()
	}
	b := base{Active: active, Subnets: strings.Join(parts, " ")}
	if sess := s.currentSession(r); sess != nil {
		b.CSRF = sess.csrf
	}
	return b
}

func (s *Server) err(w http.ResponseWriter, err error) {
	log.Printf("web error: %v", err)
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

// StartScan kicks off a scan in the background if none is running.
func (s *Server) StartScan(kind string) {
	go func() {
		// Detached from the request context: a scan outlives the click.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if _, err := s.Runner.Run(ctx, scan.Options{Kind: kind, Subnets: s.Subnets}); err != nil {
			log.Printf("scan: %v", err)
		}
	}()
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	kind := "quick"
	if r.URL.Query().Get("full") == "1" {
		kind = "full"
	}
	s.StartScan(kind)
	// Give the runner a beat to flip to running so the poller engages.
	time.Sleep(150 * time.Millisecond)
	s.handleScanStatus(w, r)
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	if err := s.render.partial(w, "scan_status", s.Runner.Snapshot()); err != nil {
		s.err(w, err)
	}
}

