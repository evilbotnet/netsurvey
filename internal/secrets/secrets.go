// Package secrets is a minimal passphrase-encrypted store for the occasional
// device credential (a web-UI password, an API key). It is deliberately NOT
// a full vault: values are encrypted with age's scrypt recipient, and the
// derived identity lives only in memory while a session is unlocked.
package secrets

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"time"

	"filippo.io/age"
)

// idleTimeout locks an Unlocked identity after this much inactivity.
const idleTimeout = 15 * time.Minute

// scryptWorkFactor is age's default-ish cost; high enough for a homelab
// passphrase, low enough to unlock in well under a second.
const scryptWorkFactor = 18

// Unlocked holds an in-memory age identity derived from the passphrase.
// It auto-expires after idleTimeout of no use. Never persisted.
type Unlocked struct {
	mu         sync.Mutex
	recipient  *age.ScryptRecipient
	identity   *age.ScryptIdentity
	lastUsed   time.Time
}

// Unlock derives the age identity/recipient from a passphrase.
func Unlock(passphrase string) (*Unlocked, error) {
	if passphrase == "" {
		return nil, fmt.Errorf("passphrase required")
	}
	rec, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	rec.SetWorkFactor(scryptWorkFactor)
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	return &Unlocked{recipient: rec, identity: id, lastUsed: time.Now()}, nil
}

// Expired reports whether the idle timeout has elapsed.
func (u *Unlocked) Expired() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return time.Since(u.lastUsed) > idleTimeout
}

func (u *Unlocked) touch() {
	u.mu.Lock()
	u.lastUsed = time.Now()
	u.mu.Unlock()
}

// Encrypt seals plaintext to an age armored ciphertext.
func (u *Unlocked) Encrypt(plaintext string) ([]byte, error) {
	u.touch()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, u.recipient)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decrypt opens an age ciphertext produced by Encrypt.
func (u *Unlocked) Decrypt(ciphertext []byte) (string, error) {
	u.touch()
	r, err := age.Decrypt(bytes.NewReader(ciphertext), u.identity)
	if err != nil {
		return "", err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// VerifyToken is the magic string stored encrypted to validate that a later
// passphrase matches the one that initialized the store.
const VerifyToken = "netsurvey-secret-store-v1"
