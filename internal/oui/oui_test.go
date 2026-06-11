package oui

import (
	"strings"
	"testing"
)

func TestLookupKnownVendors(t *testing.T) {
	cases := []struct {
		mac        string
		wantSubstr string
	}{
		{"b8:27:eb:00:00:01", "Raspberry Pi"}, // classic Pi OUI
		{"e0:63:da:00:00:01", "Ubiquiti"},
		{"00:00:01:00:00:01", "Xerox"},
	}
	for _, c := range cases {
		got := Lookup(c.mac)
		if !strings.Contains(got, c.wantSubstr) {
			t.Errorf("Lookup(%q) = %q, want substring %q", c.mac, got, c.wantSubstr)
		}
	}
}

func TestLookupUnknown(t *testing.T) {
	if got := Lookup("f2:11:22:33:44:55"); got != "" {
		t.Errorf("randomized MAC resolved to %q, want empty", got)
	}
	if got := Lookup("zz"); got != "" {
		t.Errorf("garbage resolved to %q", got)
	}
}
