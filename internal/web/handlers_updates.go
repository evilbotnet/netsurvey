package web

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/evilbotnet/netsurvey/internal/store"
	"github.com/evilbotnet/netsurvey/internal/updates"
)

type updatesData struct {
	base
	Managed []managedRow
	Runs    []store.UpdateRun
}

type managedRow struct {
	Device  store.ManagedDevice
	Pending int
}

func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request) {
	managed, err := s.Store.ManagedDevices()
	if err != nil {
		s.err(w, err)
		return
	}
	d := updatesData{base: s.base(r, "updates")}
	for _, m := range managed {
		row := managedRow{Device: m}
		if f, _ := s.Store.HostFacts(m.ID); f != nil {
			row.Pending = f.UpdatesPending
		}
		d.Managed = append(d.Managed, row)
	}
	if d.Runs, err = s.Store.ListUpdateRuns(20); err != nil {
		s.err(w, err)
		return
	}
	if err := s.render.page(w, "updates", d); err != nil {
		s.err(w, err)
	}
}

func (s *Server) handleUpdateRun(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	dry := r.FormValue("mode") != "apply"

	var ids []int64
	for _, v := range r.Form["device"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		fmt.Fprint(w, `<span style="color:var(--red)">select at least one host</span>`)
		return
	}

	managed, err := s.Store.ManagedDevices()
	if err != nil {
		s.err(w, err)
		return
	}
	byID := map[int64]store.ManagedDevice{}
	for _, m := range managed {
		byID[m.ID] = m
	}
	var targets []store.ManagedDevice
	for _, id := range ids {
		if m, ok := byID[id]; ok {
			targets = append(targets, m)
		}
	}

	runner, err := updates.New(s.Store, s.DataDir, 3)
	if err != nil {
		s.err(w, err)
		return
	}
	runID, err := s.Store.CreateUpdateRun(dry, "web", ids)
	if err != nil {
		s.err(w, err)
		return
	}
	// Run in the background; the run page polls for progress.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
		defer cancel()
		runner.Execute(ctx, runID, targets, dry)
	}()

	// htmx: redirect the browser to the live run page.
	w.Header().Set("HX-Redirect", fmt.Sprintf("/updates/runs/%d", runID))
	fmt.Fprintf(w, `<a href="/updates/runs/%d">run #%d started →</a>`, runID, runID)
}

type updateRunData struct {
	base
	Run    *store.UpdateRun
	Hosts  []store.UpdateRunHost
	Active bool
}

func (s *Server) handleUpdateRunView(w http.ResponseWriter, r *http.Request) {
	s.renderUpdateRun(w, r, false)
}

func (s *Server) handleUpdateRunBody(w http.ResponseWriter, r *http.Request) {
	s.renderUpdateRun(w, r, true)
}

func (s *Server) renderUpdateRun(w http.ResponseWriter, r *http.Request, bodyOnly bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	run, hosts, err := s.Store.GetUpdateRun(id)
	if err != nil {
		s.err(w, err)
		return
	}
	if run == nil {
		http.NotFound(w, r)
		return
	}
	active := run.FinishedAt.IsZero()
	data := updateRunData{base: s.base(r, "updates"), Run: run, Hosts: hosts, Active: active}
	if bodyOnly {
		if err := s.render.partial(w, "update_run_body", data); err != nil {
			s.err(w, err)
		}
		return
	}
	if err := s.render.page(w, "update_run", data); err != nil {
		s.err(w, err)
	}
}
