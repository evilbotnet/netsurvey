package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/evilbotnet/netsurvey/internal/secrets"
)

const (
	sessionCookie  = "netsurvey_session"
	sessionTimeout = 12 * time.Hour
)

// session is a logged-in browser session. The secret-store identity, when
// unlocked, lives here in memory only and expires on its own shorter idle
// timeout (see secrets.go).
type session struct {
	token     string
	csrf      string
	created   time.Time
	lastSeen  time.Time
	unlock    *secrets.Unlocked // nil until the secret store is unlocked
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]*session
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: map[string]*session{}}
}

func (ss *sessionStore) create() *session {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := time.Now()
	s := &session{token: randToken(), csrf: randToken(), created: now, lastSeen: now}
	ss.sessions[s.token] = s
	return s
}

func (ss *sessionStore) get(token string) *session {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s := ss.sessions[token]
	if s == nil {
		return nil
	}
	if time.Since(s.lastSeen) > sessionTimeout {
		delete(ss.sessions, token)
		return nil
	}
	s.lastSeen = time.Now()
	return s
}

func (ss *sessionStore) destroy(token string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	delete(ss.sessions, token)
}

func randToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- password hashing (argon2id) ---

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, 3, 64*1024, 4, 32)
	return "argon2id$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(key)
}

func verifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 3 || parts[0] != "argon2id" {
		return false
	}
	salt, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, 3, 64*1024, 4, 32)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// --- request helpers ---

// currentSession returns the session for a request, or nil.
func (s *Server) currentSession(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	return s.sessions.get(c.Value)
}

// authEnabled reports whether a UI password has been set.
func (s *Server) authEnabled() bool {
	h, _ := s.Store.Setting("ui_password_hash")
	return h != ""
}

func setSessionCookie(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   int(sessionTimeout.Seconds()),
	})
}
