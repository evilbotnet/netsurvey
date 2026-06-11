// Package sshx wraps golang.org/x/crypto/ssh with the conventions netsurvey
// needs: a single managed ed25519 key ("homelab-ops"), trust-on-first-use
// host key verification, and bounded-timeout sessions.
package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const keyName = "homelab_ops_ed25519"

// KeyPaths returns the private and public key paths within the data dir.
func KeyPaths(dataDir string) (priv, pub string) {
	priv = filepath.Join(dataDir, keyName)
	return priv, priv + ".pub"
}

// EnsureKey generates the managed ed25519 keypair on first use and returns
// the signer plus the authorized_keys-format public line.
func EnsureKey(dataDir string) (ssh.Signer, string, error) {
	privPath, pubPath := KeyPaths(dataDir)
	if data, err := os.ReadFile(privPath); err == nil {
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, "", fmt.Errorf("parse existing key: %w", err)
		}
		pub, _ := os.ReadFile(pubPath)
		return signer, string(pub), nil
	}

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	pemBlock, err := ssh.MarshalPrivateKey(privKey, "netsurvey homelab-ops")
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(privPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		return nil, "", err
	}

	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, "", err
	}
	authLine := string(ssh.MarshalAuthorizedKey(sshPub))
	authLine = authLine[:len(authLine)-1] + " netsurvey-homelab-ops\n"
	if err := os.WriteFile(pubPath, []byte(authLine), 0o644); err != nil {
		return nil, "", err
	}

	signer, err := ssh.NewSignerFromKey(privKey)
	return signer, authLine, err
}

// PublicKeyLine returns the authorized_keys line, generating the key if
// needed.
func PublicKeyLine(dataDir string) (string, error) {
	_, line, err := EnsureKey(dataDir)
	return line, err
}
