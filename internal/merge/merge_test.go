package merge

import (
	"testing"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func devices(t *testing.T, st *store.Store) []*model.Device {
	t.Helper()
	out, err := st.ListDevices(store.ListFilter{IncludeEphemeral: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNewMACCreatesDevice(t *testing.T) {
	st := newStore(t)
	err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: "b8:27:eb:aa:bb:cc", IP: "192.168.1.50", Vendor: "Raspberry Pi Trading Ltd", SeenAt: time.Now()},
	})
	if err != nil {
		t.Fatal(err)
	}
	ds := devices(t, st)
	if len(ds) != 1 {
		t.Fatalf("got %d devices, want 1", len(ds))
	}
	d := ds[0]
	if d.IdentityKind != "mac" || d.DiscVendor != "Raspberry Pi Trading Ltd" {
		t.Errorf("device = %+v", d)
	}
	if d.DiscDevType != "sbc" {
		t.Errorf("dev type = %q, want sbc", d.DiscDevType)
	}
	if len(d.IPs) != 1 || d.IPs[0] != "192.168.1.50" {
		t.Errorf("ips = %v", d.IPs)
	}
}

func TestKnownMACNewIP(t *testing.T) {
	st := newStore(t)
	mac := "b8:27:eb:aa:bb:cc"
	old := time.Now().Add(-time.Hour)
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: mac, IP: "192.168.1.50", SeenAt: old},
	}); err != nil {
		t.Fatal(err)
	}
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: mac, IP: "192.168.1.99", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	ds := devices(t, st)
	if len(ds) != 1 {
		t.Fatalf("got %d devices, want 1 (same MAC)", len(ds))
	}
	if len(ds[0].IPs) != 2 {
		t.Errorf("ips = %v, want both", ds[0].IPs)
	}
	if ds[0].IPs[0] != "192.168.1.99" {
		t.Errorf("freshest ip = %q, want 192.168.1.99", ds[0].IPs[0])
	}
}

func TestIPOnlyResolvesToKnownInterface(t *testing.T) {
	st := newStore(t)
	mac := "b8:27:eb:aa:bb:cc"
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: mac, IP: "192.168.1.50", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	// nmap-style IP-only observation with a hostname.
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourcePing, IP: "192.168.1.50", Hostname: "pi5.lan", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	ds := devices(t, st)
	if len(ds) != 1 {
		t.Fatalf("got %d devices, want 1", len(ds))
	}
	if ds[0].DiscHostname != "pi5.lan" {
		t.Errorf("hostname = %q, want pi5.lan", ds[0].DiscHostname)
	}
}

func TestProvisionalUpgrade(t *testing.T) {
	st := newStore(t)
	// IP-only first: creates a provisional device.
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourcePing, IP: "192.168.1.60", Hostname: "esp32.lan", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	ds := devices(t, st)
	if len(ds) != 1 || ds[0].IdentityKind != "ip" {
		t.Fatalf("want one provisional device, got %+v", ds)
	}
	// MAC learned for the same IP: provisional is absorbed.
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: "24:62:ab:11:22:33", IP: "192.168.1.60", Vendor: "Espressif Inc.", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	ds = devices(t, st)
	if len(ds) != 1 {
		t.Fatalf("got %d live devices, want 1 after absorb", len(ds))
	}
	d := ds[0]
	if d.IdentityKind != "mac" {
		t.Errorf("identity = %q, want mac", d.IdentityKind)
	}
	if d.DiscHostname != "esp32.lan" {
		t.Errorf("hostname lost in absorb: %q", d.DiscHostname)
	}
	if d.DiscDevType != "mcu" {
		t.Errorf("dev type = %q, want mcu", d.DiscDevType)
	}
}

func TestCuratedFieldsSurviveRescan(t *testing.T) {
	st := newStore(t)
	mac := "b8:27:eb:aa:bb:cc"
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: mac, IP: "192.168.1.50", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	d := devices(t, st)[0]
	if err := st.UpdateCurated(d.ID, "lab-pi5", "sbc", "office shelf", "", "boot drive is the silver SSD", "always-on", "pi", 22, true); err != nil {
		t.Fatal(err)
	}
	// Re-scan with a discovered hostname; curated name must win on display.
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourcePing, MAC: mac, IP: "192.168.1.50", Hostname: "raspberrypi.lan", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	d = devices(t, st)[0]
	if d.Name != "lab-pi5" || d.Location != "office shelf" {
		t.Errorf("curated fields clobbered: %+v", d)
	}
	if d.EffectiveName() != "lab-pi5" {
		t.Errorf("EffectiveName = %q", d.EffectiveName())
	}
	if d.DiscHostname != "raspberrypi.lan" {
		t.Errorf("discovered hostname not updated: %q", d.DiscHostname)
	}
}

func TestRandomizedMACQuarantine(t *testing.T) {
	st := newStore(t)
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: "f2:11:22:33:44:55", IP: "192.168.1.200", SeenAt: time.Now()},
		{Source: model.SourceARP, MAC: "b8:27:eb:aa:bb:cc", IP: "192.168.1.50", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	visible, err := st.ListDevices(store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(visible) != 1 {
		t.Fatalf("default list shows %d, want 1 (ephemeral hidden)", len(visible))
	}
	all := devices(t, st)
	if len(all) != 2 {
		t.Fatalf("all list shows %d, want 2", len(all))
	}
}

func TestHostnamePrecedence(t *testing.T) {
	st := newStore(t)
	mac := "b8:27:eb:aa:bb:cc"
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourcePing, MAC: mac, IP: "192.168.1.50", Hostname: "rdns-name.lan", SeenAt: time.Now()},
		{Source: model.SourceMDNS, MAC: mac, IP: "192.168.1.50", Hostname: "pi5.local", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	d := devices(t, st)[0]
	if d.DiscHostname != "pi5.local" {
		t.Errorf("hostname = %q, want mdns to beat rdns", d.DiscHostname)
	}
}

func TestNoiseMACDropped(t *testing.T) {
	st := newStore(t)
	if err := Reconcile(st, 0, []model.Observation{
		{Source: model.SourceARP, MAC: "ff:ff:ff:ff:ff:ff", IP: "192.168.1.255", SeenAt: time.Now()},
		{Source: model.SourceARP, MAC: "01:00:5e:00:00:fb", IP: "224.0.0.251", SeenAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	if ds := devices(t, st); len(ds) != 0 {
		t.Fatalf("noise MACs created devices: %+v", ds)
	}
}
