package sshfacts

import "testing"

const debianOut = `---NSV:uname---
Linux 6.6.31+rpt-rpi-v8 aarch64
---NSV:osrelease---
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
---NSV:uptime---
123456.78 98765.43
---NSV:pkgmgr---
apt
---NSV:pkgcount---
1843
---NSV:updates---
7
---NSV:secupdates---
2
---NSV:reboot---
yes
---NSV:ports---
22,80,443,8080,
---NSV:docker---
pihole:pihole/pihole:latest
grafana:grafana/grafana:11.0.0
---NSV:end---
`

func TestParseDebian(t *testing.T) {
	f := ParseFacts(debianOut)
	if f.OSName != "Linux" || f.Kernel != "6.6.31+rpt-rpi-v8" || f.Arch != "aarch64" {
		t.Errorf("uname parse: %+v", f)
	}
	if f.Distro != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("distro = %q", f.Distro)
	}
	if f.UptimeSeconds != 123456 {
		t.Errorf("uptime = %d", f.UptimeSeconds)
	}
	if f.PkgManager != "apt" || f.PkgCount != 1843 {
		t.Errorf("pkg = %q %d", f.PkgManager, f.PkgCount)
	}
	if f.UpdatesPending != 7 || f.SecurityUpdates != 2 {
		t.Errorf("updates = %d sec=%d", f.UpdatesPending, f.SecurityUpdates)
	}
	if !f.RebootRequired {
		t.Error("reboot required not detected")
	}
	if f.ListeningPorts != "[22,80,443,8080]" {
		t.Errorf("ports = %q", f.ListeningPorts)
	}
	if f.Containers == "" || f.Containers == "null" {
		t.Errorf("containers = %q", f.Containers)
	}
}

const fedoraOut = `---NSV:uname---
Linux 6.8.9-300.fc40.x86_64 x86_64
---NSV:osrelease---
NAME="Fedora Linux"
PRETTY_NAME="Fedora Linux 40 (Workstation Edition)"
---NSV:uptime---
500.00 1000.00
---NSV:pkgmgr---
dnf
---NSV:pkgcount---
2901
---NSV:updates---
0
---NSV:secupdates---
0
---NSV:reboot---
no
---NSV:ports---

---NSV:docker---
---NSV:end---
`

func TestParseFedoraNoUpdates(t *testing.T) {
	f := ParseFacts(fedoraOut)
	if f.Distro != "Fedora Linux 40 (Workstation Edition)" {
		t.Errorf("distro = %q", f.Distro)
	}
	if f.PkgManager != "dnf" {
		t.Errorf("pkgmgr = %q", f.PkgManager)
	}
	if f.UpdatesPending != 0 {
		t.Errorf("updates = %d, want 0", f.UpdatesPending)
	}
	if f.RebootRequired {
		t.Error("reboot should be false")
	}
	if f.ListeningPorts != "" {
		t.Errorf("ports = %q, want empty", f.ListeningPorts)
	}
	if f.Containers != "" {
		t.Errorf("containers = %q, want empty", f.Containers)
	}
}
