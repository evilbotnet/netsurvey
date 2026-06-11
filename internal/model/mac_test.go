package model

import "testing"

func TestNormalizeMAC(t *testing.T) {
	cases := []struct{ in, want string }{
		{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"},
		{"0:1c:42:0:0:8", "00:1c:42:00:00:08"}, // macOS arp drops leading zeros
		{"e0-63-da-11-22-33", "e0:63:da:11:22:33"}, // Windows dashes
		{" aa:bb:cc:dd:ee:ff ", "aa:bb:cc:dd:ee:ff"},
		{"aa:bb:cc:dd:ee", ""},        // too short
		{"aa:bb:cc:dd:ee:ff:00", ""},  // too long
		{"gg:bb:cc:dd:ee:ff", ""},     // bad hex
		{"", ""},
		{"(incomplete)", ""},
	}
	for _, c := range cases {
		if got := NormalizeMAC(c.in); got != c.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsRandomizedMAC(t *testing.T) {
	cases := []struct {
		mac  string
		want bool
	}{
		{"e0:63:da:11:22:33", false}, // Ubiquiti, global
		{"b8:27:eb:aa:bb:cc", false}, // Raspberry Pi, global
		{"f2:11:22:33:44:55", true},  // locally administered (x2/x6/xa/xe)
		{"06:11:22:33:44:55", true},
		{"aa:11:22:33:44:55", true},
		{"5e:11:22:33:44:55", true},
	}
	for _, c := range cases {
		if got := IsRandomizedMAC(c.mac); got != c.want {
			t.Errorf("IsRandomizedMAC(%q) = %v, want %v", c.mac, got, c.want)
		}
	}
}

func TestIsNoiseMAC(t *testing.T) {
	cases := []struct {
		mac  string
		want bool
	}{
		{"ff:ff:ff:ff:ff:ff", true},
		{"01:00:5e:00:00:16", true}, // IPv4 multicast
		{"33:33:00:00:00:fb", true}, // IPv6 multicast
		{"e0:63:da:11:22:33", false},
	}
	for _, c := range cases {
		if got := IsNoiseMAC(c.mac); got != c.want {
			t.Errorf("IsNoiseMAC(%q) = %v, want %v", c.mac, got, c.want)
		}
	}
}
