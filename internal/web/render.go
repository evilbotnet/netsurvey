package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

var funcs = template.FuncMap{
	"age":      humanAge,
	"dotClass": dotClass,
	"trunc": func(s string, n int) string {
		if len(s) <= n {
			return s
		}
		return s[:n-1] + "…"
	},
	"join": strings.Join,
	"json": func(v any) (template.JS, error) {
		b, err := json.Marshal(v)
		return template.JS(b), err
	},
	"firstIP": func(d *model.Device) string {
		if len(d.IPs) > 0 {
			return d.IPs[0]
		}
		return ""
	},
	"firstMAC": func(d *model.Device) string {
		if len(d.Interfaces) > 0 {
			return d.Interfaces[0].MAC
		}
		return ""
	},
	"effType": func(d *model.Device) string {
		if d.Category != "" {
			return d.Category
		}
		return d.DiscDevType
	},
	"categories": func() []string {
		return []string{"computer", "sbc", "mcu", "network", "nas", "printer", "media", "iot", "mobile", "other"}
	},
	"presenceModes": func() []string {
		return []string{"unknown", "always-on", "intermittent", "retired"}
	},
	"uptime": func(secs int64) string {
		d := time.Duration(secs) * time.Second
		days := int(d.Hours()) / 24
		if days > 0 {
			return fmt.Sprintf("%dd %dh", days, int(d.Hours())%24)
		}
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	},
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

// dotClass maps last-seen age to a status dot color.
func dotClass(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Hour:
		return "ok"
	case d < 24*time.Hour:
		return "warn"
	default:
		return ""
	}
}

type renderer struct {
	pages    map[string]*template.Template
	partials *template.Template
}

// partialFiles are shared snippets renderable on their own (htmx swaps)
// and included in full pages.
var partialFiles = []string{
	"templates/scan_status.html",
	"templates/device_rows.html",
	"templates/update_run_body.html",
	"templates/exec_result.html",
}

func newRenderer() (*renderer, error) {
	pageFiles, err := templateFS.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	r := &renderer{pages: map[string]*template.Template{}}

	isPartial := func(name string) bool {
		for _, p := range partialFiles {
			if p == "templates/"+name {
				return true
			}
		}
		return false
	}

	for _, f := range pageFiles {
		name := f.Name()
		if name == "layout.html" || isPartial(name) {
			continue
		}
		files := append([]string{"templates/layout.html", "templates/" + name}, partialFiles...)
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, files...)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		r.pages[strings.TrimSuffix(name, ".html")] = t
	}

	r.partials, err = template.New("partials").Funcs(funcs).ParseFS(templateFS, partialFiles...)
	return r, err
}

func (r *renderer) page(w io.Writer, name string, data any) error {
	t, ok := r.pages[name]
	if !ok {
		return fmt.Errorf("unknown page template %q", name)
	}
	return t.ExecuteTemplate(w, "layout.html", data)
}

func (r *renderer) partial(w io.Writer, name string, data any) error {
	return r.partials.ExecuteTemplate(w, name, data)
}
