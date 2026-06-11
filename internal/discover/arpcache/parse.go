package arpcache

import (
	"strings"
)

// parseBSDARP handles macOS/BSD `arp -an`:
//
//	? (192.168.1.1) at e0:63:da:11:22:33 on en0 ifscope [ethernet]
//	? (192.168.1.77) at (incomplete) on en0 ifscope [ethernet]
func parseBSDARP(out string) []entry {
	var entries []entry
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "at" {
			continue
		}
		ip := strings.Trim(fields[1], "()")
		mac := fields[3]
		if mac == "(incomplete)" || !strings.Contains(ip, ".") {
			continue
		}
		entries = append(entries, entry{IP: ip, MAC: mac})
	}
	return entries
}

// parseProcNetARP handles Linux /proc/net/arp:
//
//	IP address       HW type     Flags       HW address            Mask     Device
//	192.168.1.1      0x1         0x2         e0:63:da:11:22:33     *        eth0
//
// Flags 0x0 means incomplete.
func parseProcNetARP(out string) []entry {
	var entries []entry
	first := true
	for line := range strings.Lines(out) {
		if first { // header
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[2] == "0x0" || fields[3] == "00:00:00:00:00:00" {
			continue
		}
		entries = append(entries, entry{IP: fields[0], MAC: fields[3]})
	}
	return entries
}

// parseIPNeigh handles `ip neigh show`:
//
//	192.168.1.1 dev eth0 lladdr e0:63:da:11:22:33 REACHABLE
//	192.168.1.99 dev eth0 FAILED
func parseIPNeigh(out string) []entry {
	var entries []entry
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		state := fields[len(fields)-1]
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		var mac string
		for i, f := range fields {
			if f == "lladdr" && i+1 < len(fields) {
				mac = fields[i+1]
			}
		}
		if mac == "" || !strings.Contains(fields[0], ".") {
			continue
		}
		entries = append(entries, entry{IP: fields[0], MAC: mac})
	}
	return entries
}

// parseWindowsARP handles `arp -a`:
//
//	Interface: 192.168.1.10 --- 0x4
//	  Internet Address      Physical Address      Type
//	  192.168.1.1           e0-63-da-11-22-33     dynamic
func parseWindowsARP(out string) []entry {
	var entries []entry
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.Contains(fields[0], ".") {
			continue
		}
		typ := fields[2]
		if typ != "dynamic" && typ != "static" {
			continue
		}
		entries = append(entries, entry{IP: fields[0], MAC: fields[1]})
	}
	return entries
}
