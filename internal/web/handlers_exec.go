package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/remoteexec"
)

// handleExec runs an ad-hoc command on a bootstrapped host. Guarded by:
//   - an authenticated session (authMiddleware),
//   - a valid CSRF token (csrfMiddleware),
//   - an unlocked secret store this session (the chosen second factor).
//
// Every run is recorded in command_runs with its output. Execution is
// synchronous (commands are bounded by a per-host timeout) and the result
// fragment is swapped into the page by htmx.
func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil || sess.sessionUnlock() == nil {
		w.WriteHeader(http.StatusForbidden)
		s.execFragment(w, "", "error", "Unlock the secret store (in the Secrets panel) to run commands.")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	command := strings.TrimSpace(r.FormValue("command"))
	if command == "" {
		s.execFragment(w, "", "error", "empty command")
		return
	}

	dev, err := s.Store.GetDevice(id)
	if err != nil {
		s.err(w, err)
		return
	}
	if dev == nil || dev.SSHUser == "" || len(dev.IPs) == 0 {
		s.execFragment(w, command, "error", "device has no SSH user or no current IP — bootstrap it first")
		return
	}

	runID, err := s.Store.CreateCommandRun(id, command, "web")
	if err != nil {
		s.err(w, err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), remoteexec.DefaultTimeout+15*time.Second)
	defer cancel()
	res := remoteexec.Run(ctx, s.DataDir, dev.IPs[0], dev.SSHPort, dev.SSHUser, command, remoteexec.DefaultTimeout)
	s.Store.FinishCommandRun(runID, res.Status, res.ExitCode, res.Output)

	s.execFragment(w, command, res.Status, res.Output)
}

// execFragment renders the command result block htmx swaps in.
func (s *Server) execFragment(w http.ResponseWriter, command, status, output string) {
	data := map[string]any{"Command": command, "Status": status, "Output": output}
	if err := s.render.partial(w, "exec_result", data); err != nil {
		s.err(w, err)
	}
}
