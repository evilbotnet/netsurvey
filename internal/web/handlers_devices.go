package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/remoteexec"
	"github.com/evilbotnet/netsurvey/internal/scan"
	"github.com/evilbotnet/netsurvey/internal/store"
)

type dashboardData struct {
	base
	Stats struct {
		Total, Online, New, Stale, UpdatesPending int
	}
	ScanStatus     scan.Status
	StaleDevices   []*model.Device
	NewDevices     []*model.Device
	PendingDevices []pendingDevice
}

type pendingDevice struct {
	Device *model.Device
	Facts  *model.HostFacts
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	devices, err := s.Store.ListDevices(store.ListFilter{})
	if err != nil {
		s.err(w, err)
		return
	}
	d := dashboardData{base: s.base(r, "dashboard"), ScanStatus: s.Runner.Snapshot()}
	now := time.Now()
	for _, dev := range devices {
		d.Stats.Total++
		if now.Sub(dev.LastSeen) < time.Hour {
			d.Stats.Online++
		}
		if now.Sub(dev.FirstSeen) < 7*24*time.Hour {
			d.Stats.New++
			if len(d.NewDevices) < 15 {
				d.NewDevices = append(d.NewDevices, dev)
			}
		}
		if dev.PresenceMode == "always-on" && now.Sub(dev.LastSeen) > 24*time.Hour {
			d.Stats.Stale++
			d.StaleDevices = append(d.StaleDevices, dev)
		}
		facts, err := s.Store.HostFacts(dev.ID)
		if err == nil && facts != nil && facts.UpdatesPending > 0 {
			d.Stats.UpdatesPending += facts.UpdatesPending
			d.PendingDevices = append(d.PendingDevices, pendingDevice{Device: dev, Facts: facts})
		}
	}
	if err := s.render.page(w, "dashboard", d); err != nil {
		s.err(w, err)
	}
}

type devicesData struct {
	base
	Devices   []*model.Device
	Query     string
	Ephemeral bool
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	eph := r.URL.Query().Get("ephemeral") == "1"
	devices, err := s.Store.ListDevices(store.ListFilter{Search: q, IncludeEphemeral: eph})
	if err != nil {
		s.err(w, err)
		return
	}
	data := devicesData{base: s.base(r, "devices"), Devices: devices, Query: q, Ephemeral: eph}
	if err := s.render.page(w, "devices", data); err != nil {
		s.err(w, err)
	}
}

func (s *Server) handleDeviceRows(w http.ResponseWriter, r *http.Request) {
	devices, err := s.Store.ListDevices(store.ListFilter{
		Search:           r.URL.Query().Get("q"),
		IncludeEphemeral: r.URL.Query().Get("ephemeral") == "1",
	})
	if err != nil {
		s.err(w, err)
		return
	}
	if err := s.render.partial(w, "device_rows", devices); err != nil {
		s.err(w, err)
	}
}

type deviceDetailData struct {
	base
	Device         *model.Device
	Services       []store.DeviceService
	MDNS           []model.MDNSSvc
	Facts          *model.HostFacts
	Saved          bool
	Secrets        []store.SecretEntry
	SecretUnlocked bool
	ExecPresets    []remoteexec.Preset
	RecentCommands []store.CommandRun
}

func (s *Server) handleDeviceDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	dev, err := s.Store.GetDevice(id)
	if err != nil {
		s.err(w, err)
		return
	}
	if dev == nil {
		http.NotFound(w, r)
		return
	}
	data := deviceDetailData{
		base:   s.base(r, "devices"),
		Device: dev,
		Saved:  r.URL.Query().Get("saved") == "1",
	}
	if data.Services, err = s.Store.ListServices(id); err != nil {
		s.err(w, err)
		return
	}
	if data.MDNS, err = s.Store.ListMDNS(id); err != nil {
		s.err(w, err)
		return
	}
	if data.Facts, err = s.Store.HostFacts(id); err != nil {
		s.err(w, err)
		return
	}
	if data.Secrets, err = s.Store.ListSecrets(id); err != nil {
		s.err(w, err)
		return
	}
	if sess := s.currentSession(r); sess != nil {
		data.SecretUnlocked = sess.sessionUnlock() != nil
	}
	data.ExecPresets = remoteexec.Presets
	if data.RecentCommands, err = s.Store.ListCommandRuns(id, 5); err != nil {
		s.err(w, err)
		return
	}
	if err := s.render.page(w, "device_detail", data); err != nil {
		s.err(w, err)
	}
}

func (s *Server) handleDeviceSave(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	sshPort, _ := strconv.Atoi(r.FormValue("ssh_port"))
	err = s.Store.UpdateCurated(id,
		strings.TrimSpace(r.FormValue("name")),
		r.FormValue("category"),
		strings.TrimSpace(r.FormValue("location")),
		strings.TrimSpace(r.FormValue("owner")),
		strings.TrimSpace(r.FormValue("notes")),
		r.FormValue("presence_mode"),
		strings.TrimSpace(r.FormValue("ssh_user")),
		sshPort,
		r.FormValue("update_managed") == "1",
	)
	if err != nil {
		s.err(w, err)
		return
	}
	var tags []string
	for _, t := range strings.Split(r.FormValue("tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	if err := s.Store.SetTags(id, tags); err != nil {
		s.err(w, err)
		return
	}
	http.Redirect(w, r, "/devices/"+strconv.FormatInt(id, 10)+"?saved=1", http.StatusSeeOther)
}
