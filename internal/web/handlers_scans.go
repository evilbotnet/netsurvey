package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

func init() {
	funcs["duration"] = func(a, b time.Time) string {
		return b.Sub(a).Round(100 * time.Millisecond).String()
	}
	funcs["summarize"] = summarizeScan
}

// summarizeScan flattens the per-source summary JSON into "ping:28 arp:35".
func summarizeScan(raw string) string {
	var m map[string]struct {
		State string `json:"state"`
		Count int    `json:"count"`
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return raw
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		p := fmt.Sprintf("%s:%d", k, v.Count)
		if v.Error != "" {
			p += " ✗"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "  ")
}

type scansData struct {
	base
	Scans []model.Scan
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.Store.ListScans(100)
	if err != nil {
		s.err(w, err)
		return
	}
	if err := s.render.page(w, "scans", scansData{base: s.base(r, "scans"), Scans: scans}); err != nil {
		s.err(w, err)
	}
}
