package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/discover/nmapscan"
	"github.com/evilbotnet/netsurvey/internal/discover/unifi"
)

type settingsData struct {
	base
	UniFi struct {
		BaseURL string
		Site    string
		HasKey  bool
	}
	NmapAvailable bool
	Listen        string
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	d := settingsData{base: s.base(r, "settings")}
	d.UniFi.BaseURL, _ = s.Store.Setting("unifi_base_url")
	d.UniFi.Site, _ = s.Store.Setting("unifi_site")
	if d.UniFi.Site == "" {
		d.UniFi.Site = "default"
	}
	key, _ := s.Store.Setting("unifi_api_key")
	d.UniFi.HasKey = key != ""
	d.NmapAvailable = nmapscan.Available()
	d.Listen = s.Listen
	if err := s.render.page(w, "settings", d); err != nil {
		s.err(w, err)
	}
}

// handleUniFiSave validates (when ?test=1) and persists UniFi credentials.
// A masked key value (all bullets) means "keep the existing key".
func (s *Server) handleUniFiSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	baseURL := strings.TrimSpace(r.FormValue("base_url"))
	site := strings.TrimSpace(r.FormValue("site"))
	if site == "" {
		site = "default"
	}
	key := r.FormValue("api_key")
	if strings.Trim(key, "•") == "" { // unchanged masked value
		key, _ = s.Store.Setting("unifi_api_key")
	}

	if baseURL == "" || key == "" {
		fmt.Fprint(w, `<span style="color:var(--red)">router and api key are required</span>`)
		return
	}

	if r.URL.Query().Get("test") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		client := unifi.New(baseURL, key, site)
		sites, err := client.Sites(ctx)
		if err != nil {
			fmt.Fprintf(w, `<span style="color:var(--red)">✗ %s</span>`, template_escape(err.Error()))
			return
		}
		names := make([]string, len(sites))
		for i, st := range sites {
			names[i] = st.Name
		}
		s.saveUniFi(baseURL, key, site)
		fmt.Fprintf(w, `<span style="color:var(--signal)">✓ connected — site(s): %s. saved.</span>`,
			template_escape(strings.Join(names, ", ")))
		return
	}

	s.saveUniFi(baseURL, key, site)
	fmt.Fprint(w, `<span style="color:var(--signal)">saved</span>`)
}

func (s *Server) saveUniFi(baseURL, key, site string) {
	s.Store.SetSetting("unifi_base_url", baseURL)
	s.Store.SetSetting("unifi_api_key", key)
	s.Store.SetSetting("unifi_site", site)
}

// template_escape is a tiny HTML escaper for the inline fragments above.
func template_escape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}
