// Package oui resolves MAC address prefixes to vendor names using an
// embedded copy of the Wireshark manuf database (MA-L 24-bit, MA-M 28-bit
// and MA-S 36-bit blocks). Regenerate data/oui.txt.gz with `make oui-fetch`.
package oui

import (
	"bufio"
	"compress/gzip"
	"bytes"
	_ "embed"
	"strings"
	"sync"
)

//go:embed data/oui.txt.gz
var rawGz []byte

var (
	once   sync.Once
	by24   map[string]string
	by28   map[string]string
	by36   map[string]string
)

func load() {
	by24 = make(map[string]string, 40000)
	by28 = make(map[string]string, 6000)
	by36 = make(map[string]string, 6000)

	zr, err := gzip.NewReader(bytes.NewReader(rawGz))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		// prefix \t short \t long (long optional)
		if len(fields) < 2 {
			continue
		}
		prefix := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimSpace(fields[len(fields)-1])
		if name == "" {
			name = strings.TrimSpace(fields[1])
		}
		switch {
		case strings.HasSuffix(prefix, "/28"):
			// aa:bb:cc:d0:00:00/28 → key aa:bb:cc:d (first 28 bits)
			p := strings.TrimSuffix(prefix, "/28")
			p = strings.ReplaceAll(p, ":", "")
			if len(p) >= 7 {
				by28[p[:7]] = name
			}
		case strings.HasSuffix(prefix, "/36"):
			p := strings.TrimSuffix(prefix, "/36")
			p = strings.ReplaceAll(p, ":", "")
			if len(p) >= 9 {
				by36[p[:9]] = name
			}
		default:
			p := strings.ReplaceAll(prefix, ":", "")
			if len(p) >= 6 {
				by24[p[:6]] = name
			}
		}
	}
}

// Lookup returns the vendor for a normalized MAC (aa:bb:cc:dd:ee:ff),
// checking the most specific registry block first. Empty if unknown.
func Lookup(mac string) string {
	once.Do(load)
	hex := strings.ReplaceAll(strings.ToLower(mac), ":", "")
	if len(hex) < 6 {
		return ""
	}
	if len(hex) >= 9 {
		if v, ok := by36[hex[:9]]; ok {
			return v
		}
	}
	if len(hex) >= 7 {
		if v, ok := by28[hex[:7]]; ok {
			return v
		}
	}
	return by24[hex[:6]]
}
