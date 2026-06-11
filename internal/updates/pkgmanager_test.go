package updates

import "testing"

func TestAptParsePending(t *testing.T) {
	out := `Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  curl libcurl4 openssh-server
3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst curl [7.88.1-10] (7.88.1-10+deb12u5 Debian:12)
Inst libcurl4 [7.88.1-10] (7.88.1-10+deb12u5 Debian:12)
Inst openssh-server [9.2p1-2] (9.2p1-2+deb12u2 Debian:12 [amd64])
Conf curl (7.88.1-10+deb12u5 Debian:12)
`
	if n := (apt{}).ParsePending(out); n != 3 {
		t.Errorf("apt pending = %d, want 3", n)
	}
}

func TestAptDryRunSuccess(t *testing.T) {
	if !(apt{}).DryRunSuccess(0) {
		t.Error("apt code 0 should be success")
	}
	if (apt{}).DryRunSuccess(100) {
		t.Error("apt code 100 should NOT be success")
	}
}

func TestDnfExit100(t *testing.T) {
	// The crucial dnf gotcha: check-update exits 100 when updates exist.
	if !(dnf{}).DryRunSuccess(100) {
		t.Error("dnf code 100 must be treated as success (updates available)")
	}
	if !(dnf{}).DryRunSuccess(0) {
		t.Error("dnf code 0 must be success (no updates)")
	}
	if (dnf{}).DryRunSuccess(1) {
		t.Error("dnf code 1 is a real error, not success")
	}
}

func TestDnfParsePending(t *testing.T) {
	out := `Last metadata expiration check: 0:05:12 ago on Tue Jun 10 2026.

kernel.x86_64                     6.8.10-300.fc40        updates
curl.x86_64                       8.6.0-8.fc40           updates
vim-common.x86_64                 9.1.393-1.fc40         updates

Obsoleting Packages
old-pkg.noarch                    1.0-1.fc40             updates
`
	if n := (dnf{}).ParsePending(out); n != 3 {
		t.Errorf("dnf pending = %d, want 3 (obsoleting excluded)", n)
	}
}

func TestForUnknown(t *testing.T) {
	if For("none") != nil || For("brew") != nil {
		t.Error("unknown package manager should return nil")
	}
	if For("apt") == nil || For("dnf") == nil {
		t.Error("apt/dnf should resolve")
	}
}
