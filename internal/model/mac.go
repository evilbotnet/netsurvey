package model

import "strings"

// NormalizeMAC canonicalizes a MAC to lowercase aa:bb:cc:dd:ee:ff form,
// tolerating missing leading zeros (macOS arp prints "0:1c:42:0:0:8") and
// dash separators (Windows). Returns "" if the input is not a 48-bit MAC.
func NormalizeMAC(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	raw = strings.ReplaceAll(raw, "-", ":")
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return ""
	}
	var b strings.Builder
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return ""
		}
		for _, c := range p {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return ""
			}
		}
		if i > 0 {
			b.WriteByte(':')
		}
		if len(p) == 1 {
			b.WriteByte('0')
		}
		b.WriteString(p)
	}
	return b.String()
}

// IsRandomizedMAC reports whether a normalized MAC has the locally
// administered bit set (second hex digit 2, 6, a or e) — the signature of
// iOS/Android per-network MAC randomization. Globally unique vendor MACs
// have it clear.
func IsRandomizedMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	switch mac[1] {
	case '2', '6', 'a', 'e':
		return true
	}
	return false
}

// IsNoiseMAC reports broadcast/multicast MACs that should never become
// inventory entries.
func IsNoiseMAC(mac string) bool {
	if mac == "ff:ff:ff:ff:ff:ff" {
		return true
	}
	// Multicast: low bit of first octet set.
	if len(mac) >= 2 {
		switch mac[1] {
		case '1', '3', '5', '7', '9', 'b', 'd', 'f':
			return true
		}
	}
	return false
}
