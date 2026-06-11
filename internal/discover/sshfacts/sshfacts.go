// Package sshfacts enriches credentialed hosts over SSH: OS, kernel,
// uptime, package counts, pending updates, listening ports and containers.
// It only touches devices the user has given an ssh_user (curated), using
// the managed homelab-ops key. One command, sentinel-sectioned output.
package sshfacts

import (
	"context"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
	"github.com/evilbotnet/netsurvey/internal/sshx"
	"github.com/evilbotnet/netsurvey/internal/store"
)

// factsCmd gathers everything in one round-trip. Sentinels delimit sections
// so the parser is robust to distro variation. Failures within a section
// just yield an empty section.
const factsCmd = `
echo '---NSV:uname---'; uname -srm 2>/dev/null
echo '---NSV:osrelease---'; cat /etc/os-release 2>/dev/null
echo '---NSV:uptime---'; cat /proc/uptime 2>/dev/null
echo '---NSV:pkgmgr---'; (command -v apt-get >/dev/null && echo apt) || (command -v dnf >/dev/null && echo dnf) || echo none
echo '---NSV:pkgcount---'; (dpkg-query -f '.\n' -W 2>/dev/null | wc -l) || (rpm -qa 2>/dev/null | wc -l) || echo 0
echo '---NSV:updates---'; (apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -c '^Inst') || (dnf -q check-update 2>/dev/null | grep -cE '^[a-zA-Z0-9]') || echo 0
echo '---NSV:secupdates---'; (apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep '^Inst' | grep -ci security) || echo 0
echo '---NSV:reboot---'; ([ -f /var/run/reboot-required ] && echo yes) || (needs-restarting -r >/dev/null 2>&1 || echo maybe) || echo no
echo '---NSV:ports---'; (ss -tlnH 2>/dev/null || netstat -tln 2>/dev/null) | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un | head -50 | tr '\n' ','
echo
echo '---NSV:docker---'; (docker ps --format '{{.Names}}:{{.Image}}' 2>/dev/null | head -40) || true
echo '---NSV:end---'
`

type Source struct {
	Store   *store.Store
	DataDir string
	Signer  ssh.Signer
}

// New builds the source, generating the managed key if needed. Returns nil
// only on key error.
func New(st *store.Store, dataDir string) (*Source, error) {
	signer, _, err := sshx.EnsureKey(dataDir)
	if err != nil {
		return nil, err
	}
	return &Source{Store: st, DataDir: dataDir, Signer: signer}, nil
}

func (s *Source) Name() string { return model.SourceSSH }

// Collect enriches every device that has a curated ssh_user. Per-host
// failures are skipped silently (host may be offline); the scan continues.
func (s *Source) Collect(ctx context.Context, _ discover.Target) ([]model.Observation, error) {
	devices, err := s.Store.ListDevices(store.ListFilter{IncludeEphemeral: true})
	if err != nil {
		return nil, err
	}
	var out []model.Observation
	for _, d := range devices {
		if d.SSHUser == "" || len(d.IPs) == 0 {
			continue
		}
		obs, err := s.collectHost(ctx, d.IPs[0], d.SSHPort, d.SSHUser)
		if err != nil {
			continue // offline or unreachable; not fatal
		}
		out = append(out, obs)
	}
	return out, nil
}

func (s *Source) collectHost(ctx context.Context, ip string, port int, user string) (model.Observation, error) {
	client, err := sshx.Dial(sshx.Config{
		DataDir: s.DataDir, Host: ip, Port: port, User: user,
		Signer: s.Signer, AllowNewHost: true, Timeout: 8 * time.Second,
	})
	if err != nil {
		return model.Observation{}, err
	}
	defer client.Close()

	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	output, err := sshx.Run(cctx, client, factsCmd)
	if err != nil && output == "" {
		return model.Observation{}, err
	}
	facts := ParseFacts(output)
	facts.CollectedAt = time.Now()
	return model.Observation{
		Source: model.SourceSSH,
		IP:     ip,
		OS:     facts.Distro,
		Facts:  facts,
		SeenAt: time.Now(),
	}, nil
}
