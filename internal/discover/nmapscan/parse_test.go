package nmapscan

import (
	"os"
	"testing"
	"time"
)

func TestParseXML(t *testing.T) {
	data, err := os.ReadFile("testdata/scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	obs, err := ParseXML(data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2 (down host excluded)", len(obs))
	}

	udr := obs[0]
	if udr.IP != "192.168.1.1" || udr.Hostname != "udr.lan" {
		t.Errorf("udr = %+v", udr)
	}
	if len(udr.Ports) != 3 {
		t.Errorf("udr ports = %d, want 3 (closed port excluded)", len(udr.Ports))
	}
	if udr.OS != "Linux" {
		t.Errorf("udr OS = %q, want Linux (from service ostype votes)", udr.OS)
	}
	if udr.Ports[0].Product != "OpenSSH" || udr.Ports[0].Version != "9.6" {
		t.Errorf("udr ssh service = %+v", udr.Ports[0])
	}

	pi := obs[1]
	if pi.MAC != "B8:27:EB:AA:BB:CC" || pi.Vendor != "Raspberry Pi Trading" {
		t.Errorf("pi mac/vendor = %q / %q", pi.MAC, pi.Vendor)
	}
	if pi.OS != "Linux 5.15 - 6.8" {
		t.Errorf("pi OS = %q, want osmatch to win", pi.OS)
	}
}
