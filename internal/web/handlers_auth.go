package web

import (
	"net/http"
	"strings"
)

type loginData struct {
	base
	Setup bool // true when no password is set yet (first-run)
	Error string
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if s.currentSession(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data := loginData{base: s.base(r, ""), Setup: !s.authEnabled()}
	if err := s.render.page(w, "login", data); err != nil {
		s.err(w, err)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.err(w, err)
		return
	}
	pw := r.FormValue("password")

	if !s.authEnabled() {
		// First-run: set the password.
		confirm := r.FormValue("confirm")
		if len(pw) < 8 {
			s.renderLoginErr(w, r, true, "password must be at least 8 characters")
			return
		}
		if pw != confirm {
			s.renderLoginErr(w, r, true, "passwords do not match")
			return
		}
		if err := s.Store.SetSetting("ui_password_hash", hashPassword(pw)); err != nil {
			s.err(w, err)
			return
		}
	} else if !s.verifyUIPassword(pw) {
		s.renderLoginErr(w, r, false, "incorrect password")
		return
	}

	sess := s.sessions.create()
	setSessionCookie(w, sess.token, isTLS(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess := s.currentSession(r); sess != nil {
		s.sessions.destroy(sess.token)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) verifyUIPassword(pw string) bool {
	h, _ := s.Store.Setting("ui_password_hash")
	return h != "" && verifyPassword(pw, h)
}

func (s *Server) renderLoginErr(w http.ResponseWriter, r *http.Request, setup bool, msg string) {
	w.WriteHeader(http.StatusUnauthorized)
	s.render.page(w, "login", loginData{base: s.base(r, ""), Setup: setup, Error: msg})
}

// authMiddleware gates everything except login and static assets. When no
// password is set yet, only localhost may reach the setup screen.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/static/") || p == "/login" || p == "/logout" {
			next.ServeHTTP(w, r)
			return
		}
		if s.currentSession(r) == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isTLS(r *http.Request) bool { return r.TLS != nil }
