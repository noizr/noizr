package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
	"time"

	"noizr/pkg/logger"
)

const (
	sessionCookie = "noizr_session"
	// requestHeader has to be on every change. A page on another site cannot set
	// it, so it cannot act in the user's name.
	requestHeader  = "X-Noizr-Request"
	loginsPerMin   = 10
	maxRequestSize = 64 << 10
)

type userKey struct{}

func userOf(r *http.Request) string {
	user, _ := r.Context().Value(userKey{}).(string)
	return user
}

func (c *Console) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get(requestHeader) == "" {
			writeError(w, http.StatusForbidden, "The request did not come from the console")
			return
		}
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "Please sign in")
			return
		}
		user, err := c.store.SessionUser(r.Context(), cookie.Value)
		if err != nil {
			serverError(w, "check session", err)
			return
		}
		// The user may have been removed since signing in
		if _, exists := c.cfg.Console.Users[user]; user == "" || !exists {
			writeError(w, http.StatusUnauthorized, "Please sign in")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
	})
}

func (c *Console) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(requestHeader) == "" {
		writeError(w, http.StatusForbidden, "The request did not come from the console")
		return
	}
	var login struct{ User, Password string }
	if !readJSON(w, r, &login) {
		return
	}

	address, _, _ := net.SplitHostPort(r.RemoteAddr)
	attempts, err := c.store.CountLogin(r.Context(), address)
	if err != nil {
		serverError(w, "count login", err)
		return
	}
	if attempts > loginsPerMin {
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
		return
	}

	user := strings.ToLower(strings.TrimSpace(login.User))
	want, exists := c.cfg.Console.Users[user]
	wantSum, haveSum := sha256.Sum256([]byte(want)), sha256.Sum256([]byte(login.Password))
	if subtle.ConstantTimeCompare(wantSum[:], haveSum[:]) != 1 || !exists || want == "" {
		logger.Logger.Warnf("Failed login from %s", address)
		writeError(w, http.StatusUnauthorized, "The user name or password is wrong")
		return
	}

	ttl := time.Duration(c.cfg.Console.SessionHours) * time.Hour
	token, err := c.store.CreateSession(r.Context(), user, ttl)
	if err != nil {
		serverError(w, "create session", err)
		return
	}
	c.setCookie(w, token, int(ttl.Seconds()))
	writeJSON(w, map[string]string{"user": user})
}

func (c *Console) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil && r.Header.Get(requestHeader) != "" {
		if err := c.store.DeleteSession(r.Context(), cookie.Value); err != nil {
			serverError(w, "delete session", err)
			return
		}
	}
	c.setCookie(w, "", -1)
	writeJSON(w, struct{}{})
}

func (c *Console) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: c.cfg.Console.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func (c *Console) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"user": userOf(r)})
}
