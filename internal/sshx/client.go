package sshx

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownHostsPath is where TOFU host keys are recorded.
func knownHostsPath(dataDir string) string {
	return filepath.Join(dataDir, "known_hosts")
}

// HostKeyError signals a host key that doesn't match the recorded one — a
// possible reinstall or MITM. Callers surface the remediation hint.
type HostKeyError struct{ Host string; Err error }

func (e *HostKeyError) Error() string {
	return fmt.Sprintf("host key for %s changed or unverified: %v\n"+
		"  if you reinstalled this host, run: netsurvey bootstrap --forget %s", e.Host, e.Err, e.Host)
}

// hostKeyCallback returns a TOFU callback: unknown hosts are recorded,
// changed keys are rejected.
func hostKeyCallback(dataDir string, allowNew bool) (ssh.HostKeyCallback, error) {
	path := knownHostsPath(dataDir)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.Close()
		}
	}
	base, err := knownhosts.New(path)
	if err != nil {
		return nil, err
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if ok := asKeyError(err, &keyErr); ok && len(keyErr.Want) == 0 && allowNew {
			// Unknown host: record it (TOFU).
			return appendKnownHost(path, hostname, remote, key)
		}
		return &HostKeyError{Host: hostname, Err: err}
	}, nil
}

func appendKnownHost(path, hostname string, remote net.Addr, key ssh.PublicKey) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	addrs := []string{hostname}
	if remote != nil {
		addrs = append(addrs, knownhosts.Normalize(remote.String()))
	}
	line := knownhosts.Line(addrs, key)
	_, err = f.WriteString(line + "\n")
	return err
}

// Config describes how to connect to a host.
type Config struct {
	DataDir string
	Host    string // ip or hostname
	Port    int
	User    string
	Signer  ssh.Signer       // key auth (enrichment, updates)
	Auth    []ssh.AuthMethod // overrides Signer when set (bootstrap password)
	AllowNewHost bool        // TOFU: record unknown host keys
	Timeout time.Duration
}

// Dial opens an SSH client connection honoring the TOFU policy.
func Dial(cfg Config) (*ssh.Client, error) {
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	cb, err := hostKeyCallback(cfg.DataDir, cfg.AllowNewHost)
	if err != nil {
		return nil, err
	}
	auth := cfg.Auth
	if auth == nil && cfg.Signer != nil {
		auth = []ssh.AuthMethod{ssh.PublicKeys(cfg.Signer)}
	}
	clientCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auth,
		HostKeyCallback: cb,
		Timeout:         cfg.Timeout,
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	return ssh.Dial("tcp", addr, clientCfg)
}

// Run executes a command and returns combined output, bounded by ctx.
func Run(ctx context.Context, client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	var buf bytes.Buffer
	sess.Stdout = &buf
	sess.Stderr = &buf

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		sess.Signal(ssh.SIGKILL)
		return buf.String(), ctx.Err()
	case err := <-done:
		return buf.String(), err
	}
}

// ForgetHost removes recorded host-key lines matching host from known_hosts.
func ForgetHost(dataDir, host string) error {
	path := knownHostsPath(dataDir)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var kept [][]byte
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if bytes.Contains(line, []byte(host)) {
			continue
		}
		kept = append(kept, line)
	}
	out := bytes.Join(kept, []byte("\n"))
	if len(out) > 0 {
		out = append(out, '\n')
	}
	return os.WriteFile(path, out, 0o600)
}
