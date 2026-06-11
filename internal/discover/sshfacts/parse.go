package sshfacts

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/evilbotnet/netsurvey/internal/model"
)

// ParseFacts turns the sentinel-sectioned command output into HostFacts.
func ParseFacts(out string) *model.HostFacts {
	sections := splitSections(out)
	f := &model.HostFacts{}

	if u := strings.TrimSpace(sections["uname"]); u != "" {
		parts := strings.Fields(u)
		if len(parts) >= 1 {
			f.OSName = parts[0]
		}
		if len(parts) >= 2 {
			f.Kernel = parts[1]
		}
		if len(parts) >= 3 {
			f.Arch = parts[2]
		}
	}

	f.Distro = parseDistro(sections["osrelease"])

	if up := strings.Fields(strings.TrimSpace(sections["uptime"])); len(up) >= 1 {
		if secs, err := strconv.ParseFloat(up[0], 64); err == nil {
			f.UptimeSeconds = int64(secs)
		}
	}

	f.PkgManager = strings.TrimSpace(sections["pkgmgr"])
	f.PkgCount = atoiFirst(sections["pkgcount"])
	f.UpdatesPending = atoiFirst(sections["updates"])
	f.SecurityUpdates = atoiFirst(sections["secupdates"])

	reboot := strings.TrimSpace(sections["reboot"])
	f.RebootRequired = reboot == "yes"

	f.ListeningPorts = parsePorts(sections["ports"])
	f.Containers = parseContainers(sections["docker"])
	return f
}

func splitSections(out string) map[string]string {
	sections := map[string]string{}
	var current string
	var buf strings.Builder
	flush := func() {
		if current != "" {
			sections[current] = buf.String()
		}
		buf.Reset()
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "---NSV:") && strings.HasSuffix(strings.TrimSpace(line), "---") {
			flush()
			name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "---NSV:"), "---")
			current = name
			continue
		}
		buf.WriteString(line)
		buf.WriteString("\n")
	}
	flush()
	return sections
}

// parseDistro pulls PRETTY_NAME from os-release contents.
func parseDistro(osRelease string) string {
	for _, line := range strings.Split(osRelease, "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// atoiFirst returns the first integer found in a section.
func atoiFirst(s string) int {
	for _, f := range strings.Fields(s) {
		if n, err := strconv.Atoi(f); err == nil {
			return n
		}
	}
	return 0
}

// parsePorts turns "22,80,443," into a JSON array of ints.
func parsePorts(s string) string {
	var ports []int
	seen := map[int]bool{}
	for _, p := range strings.Split(strings.TrimSpace(s), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil && !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	if len(ports) == 0 {
		return ""
	}
	b, _ := json.Marshal(ports)
	return string(b)
}

// parseContainers turns "name:image" lines into a JSON array of objects.
func parseContainers(s string) string {
	type container struct {
		Name  string `json:"name"`
		Image string `json:"image"`
	}
	var out []container
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, image, _ := strings.Cut(line, ":")
		out = append(out, container{Name: name, Image: image})
	}
	if len(out) == 0 {
		return ""
	}
	b, _ := json.Marshal(out)
	return string(b)
}
