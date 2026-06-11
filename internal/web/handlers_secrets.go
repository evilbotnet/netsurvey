package web

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/evilbotnet/netsurvey/internal/secrets"
)

// secretVerifyKey stores an encrypted VerifyToken so a passphrase can be
// validated on later unlocks without keeping the passphrase anywhere.
const secretVerifyKey = "secret_verify"

// sessionUnlock returns the live (non-expired) Unlocked for a session.
func (sess *session) sessionUnlock() *secrets.Unlocked {
	if sess.unlock == nil {
		return nil
	}
	if sess.unlock.Expired() {
		sess.unlock = nil
		return nil
	}
	return sess.unlock
}

func (s *Server) handleSecretUnlock(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil {
		http.Error(w, "no session", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	pass := r.FormValue("passphrase")
	u, err := secrets.Unlock(pass)
	if err != nil {
		s.secretMsg(w, "var(--red)", err.Error())
		return
	}

	verify, _ := s.Store.Setting(secretVerifyKey)
	if verify == "" {
		// First unlock initializes the store.
		ct, err := u.Encrypt(secrets.VerifyToken)
		if err != nil {
			s.err(w, err)
			return
		}
		if err := s.Store.SetSetting(secretVerifyKey, string(ct)); err != nil {
			s.err(w, err)
			return
		}
	} else {
		got, err := u.Decrypt([]byte(verify))
		if err != nil || got != secrets.VerifyToken {
			s.secretMsg(w, "var(--red)", "wrong passphrase")
			return
		}
	}
	sess.unlock = u
	w.Header().Set("HX-Refresh", "true")
	s.secretMsg(w, "var(--signal)", "unlocked")
}

func (s *Server) handleSecretLock(w http.ResponseWriter, r *http.Request) {
	if sess := s.currentSession(r); sess != nil {
		sess.unlock = nil
	}
	w.Header().Set("HX-Refresh", "true")
	fmt.Fprint(w, "locked")
}

func (s *Server) handleSecretSave(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	u := sess.sessionUnlock()
	if u == nil {
		http.Error(w, "secret store is locked", http.StatusForbidden)
		return
	}
	deviceID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	label := r.FormValue("label")
	value := r.FormValue("value")
	if label == "" || value == "" {
		http.Error(w, "label and value required", http.StatusBadRequest)
		return
	}
	ct, err := u.Encrypt(value)
	if err != nil {
		s.err(w, err)
		return
	}
	if err := s.Store.PutSecret(deviceID, label, r.FormValue("username"), ct); err != nil {
		s.err(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/devices/%d", deviceID), http.StatusSeeOther)
}

func (s *Server) handleSecretReveal(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	u := sess.sessionUnlock()
	if u == nil {
		http.Error(w, "locked", http.StatusForbidden)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	sec, err := s.Store.Secret(id)
	if err != nil || sec == nil {
		http.NotFound(w, r)
		return
	}
	val, err := u.Decrypt(sec.Ciphertext)
	if err != nil {
		http.Error(w, "decrypt failed", http.StatusInternalServerError)
		return
	}
	// Returned only on explicit click; rendered into a <code> reveal slot.
	fmt.Fprintf(w, `<code class="inline">%s</code>`, template_escape(val))
}

func (s *Server) handleSecretDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	deviceID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.Store.DeleteSecret(id); err != nil {
		s.err(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/devices/%d", deviceID), http.StatusSeeOther)
}

func (s *Server) secretMsg(w http.ResponseWriter, color, msg string) {
	fmt.Fprintf(w, `<span style="color:%s; font-size:11px">%s</span>`, color, template_escape(msg))
}
