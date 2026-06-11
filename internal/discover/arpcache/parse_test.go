package arpcache

import "testing"

const bsdSample = `? (192.168.1.1) at e0:63:da:11:22:33 on en0 ifscope [ethernet]
? (192.168.1.50) at 0:1c:42:0:0:8 on en0 ifscope [ethernet]
? (192.168.1.77) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`

func TestParseBSDARP(t *testing.T) {
	got := parseBSDARP(bsdSample)
	// Noise filtering (broadcast/multicast) happens in Collect; the parser
	// keeps everything that has a MAC.
	if len(got) != 4 {
		t.Fatalf("got %d entries, want 4: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.1" || got[0].MAC != "e0:63:da:11:22:33" {
		t.Errorf("first entry = %+v", got[0])
	}
	if got[1].MAC != "0:1c:42:0:0:8" {
		t.Errorf("second entry MAC = %q", got[1].MAC)
	}
}

const procNetSample = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         e0:63:da:11:22:33     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.50     0x1         0x2         b8:27:eb:aa:bb:cc     *        wlan0
`

func TestParseProcNetARP(t *testing.T) {
	got := parseProcNetARP(procNetSample)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	if got[1].IP != "192.168.1.50" || got[1].MAC != "b8:27:eb:aa:bb:cc" {
		t.Errorf("second entry = %+v", got[1])
	}
}

const ipNeighSample = `192.168.1.1 dev eth0 lladdr e0:63:da:11:22:33 REACHABLE
192.168.1.99 dev eth0 FAILED
192.168.1.50 dev eth0 lladdr b8:27:eb:aa:bb:cc STALE
fe80::1 dev eth0 lladdr e0:63:da:11:22:33 router REACHABLE
192.168.1.60 dev eth0 INCOMPLETE
`

func TestParseIPNeigh(t *testing.T) {
	got := parseIPNeigh(ipNeighSample)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.1" {
		t.Errorf("first = %+v", got[0])
	}
}

const windowsSample = `
Interface: 192.168.1.10 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           e0-63-da-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
`

func TestParseWindowsARP(t *testing.T) {
	got := parseWindowsARP(windowsSample)
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.1" || got[0].MAC != "e0-63-da-11-22-33" {
		t.Errorf("first = %+v", got[0])
	}
}
