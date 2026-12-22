package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionCookie = "linuxlens_session"

type authSession struct{ lastSeen time.Time }

type authState struct {
	user, passwordHash string
	userHash           [32]byte
	apiTokenHash       [32]byte
	hasAPIToken        bool
	ttl                time.Duration
	mu                 sync.Mutex
	sessions           map[string]authSession
	failures           map[string]loginFailure
	 statePath          string
}

type loginFailure struct { started time.Time; count int; blockedUntil time.Time }

func newAuthState(user, passwordHash, apiToken string, ttl time.Duration) *authState {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	a := &authState{user: user, passwordHash: passwordHash, ttl: ttl, statePath: "/var/lib/linuxlens/auth.json", sessions: make(map[string]authSession), failures: make(map[string]loginFailure)}
	if b, err := os.ReadFile(a.statePath); err == nil { var saved struct{ User, PasswordHash string }; if json.Unmarshal(b, &saved) == nil && saved.User != "" && saved.PasswordHash != "" { a.user, a.passwordHash = saved.User, saved.PasswordHash } }
	a.userHash = sha256.Sum256([]byte(user))
	if apiToken != "" {
		a.apiTokenHash = sha256.Sum256([]byte(apiToken))
		a.hasAPIToken = true
	}
	return a
}

func (a *authState) changeCredentials(user, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost); if err != nil { return err }
	if err := os.WriteFile(a.statePath, mustJSON(struct{ User, PasswordHash string }{user, string(hash)}), 0o600); err != nil { return err }
	a.mu.Lock(); a.user, a.passwordHash = user, string(hash); a.userHash = sha256.Sum256([]byte(user)); a.sessions = make(map[string]authSession); a.mu.Unlock(); return nil
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func (a *authState) loginBlocked(ip string, now time.Time) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.failures[ip]
	if !ok { return 0 }
	if now.Before(f.blockedUntil) { return f.blockedUntil.Sub(now) }
	if now.Sub(f.started) >= 15*time.Minute { delete(a.failures, ip); return 0 }
	return 0
}

func (a *authState) loginFailed(ip string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failures[ip]
	if f.started.IsZero() || now.Sub(f.started) >= 15*time.Minute { f = loginFailure{started: now} }
	f.count++
	if f.count >= 5 { f.blockedUntil = now.Add(15*time.Minute) }
	a.failures[ip] = f
	if len(a.failures) > 4096 {
		for key, old := range a.failures { if now.Sub(old.started) > 30*time.Minute { delete(a.failures, key) } }
		if len(a.failures) > 4096 { for key := range a.failures { delete(a.failures, key); break } }
	}
}

func (a *authState) loginSucceeded(ip string) { a.mu.Lock(); delete(a.failures, ip); a.mu.Unlock() }

func (a *authState) enabled() bool { return a != nil && a.user != "" && a.passwordHash != "" }

func (a *authState) authenticate(user, password string) bool {
	if !a.enabled() {
		return false
	}
	gotUser := sha256.Sum256([]byte(user))
	userOK := subtle.ConstantTimeCompare(gotUser[:], a.userHash[:]) == 1
	passwordErr := bcrypt.CompareHashAndPassword([]byte(a.passwordHash), []byte(password))
	return userOK && passwordErr == nil
}

func (a *authState) issue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(time.Now())
	if len(a.sessions) >= 4096 {
		var oldest string
		var at time.Time
		for key, session := range a.sessions {
			if oldest == "" || session.lastSeen.Before(at) {
				oldest, at = key, session.lastSeen
			}
		}
		delete(a.sessions, oldest)
	}
	a.sessions[token] = authSession{lastSeen: time.Now()}
	return token, nil
}

func (a *authState) valid(token string, now time.Time) bool {
	if token == "" || len(token) != 64 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session, ok := a.sessions[token]
	if !ok || now.Sub(session.lastSeen) >= a.ttl {
		delete(a.sessions, token)
		return false
	}
	session.lastSeen = now
	a.sessions[token] = session
	return true
}

func (a *authState) revoke(token string) {
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

func (a *authState) pruneLocked(now time.Time) {
	for token, session := range a.sessions {
		if now.Sub(session.lastSeen) >= a.ttl {
			delete(a.sessions, token)
		}
	}
}

func (a *authState) bearerOK(header string) bool {
	if !a.hasAPIToken || !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))))
	return subtle.ConstantTimeCompare(got[:], a.apiTokenHash[:]) == 1
}

func sameOrigin(r *http.Request) bool {
	value := r.Header.Get("Origin")
	if value == "" {
		value = r.Header.Get("Referer")
	}
	if value == "" || strings.EqualFold(strings.TrimSpace(value), "null") {
		return true
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	requestHost := r.Host
	if host, port, splitErr := net.SplitHostPort(r.Host); splitErr == nil {
		requestHost = host
		if u.Port() != "" && u.Port() != port { return false }
	} else if u.Port() != "" { return false }
	return strings.EqualFold(u.Hostname(), strings.Trim(requestHost, "[]"))
}

func (s *Server) serveLogin(w http.ResponseWriter, r *http.Request) bool {
	if !s.auth.enabled() || r.URL.Path != "/login" {
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		data, err := fs.ReadFile(s.assets, "login.html")
		if err != nil {
			http.Error(w, "Login page unavailable", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	if !sameOrigin(r) {
		s.logRefusal(ipText(s.requestIP(r)), r.URL.Path, "login origin rejected")
		http.Error(w, "Request origin rejected", http.StatusForbidden)
		return true
	}
	ip := ipText(s.requestIP(r))
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid sign-in request", http.StatusBadRequest)
		return true
	}
	if wait := s.auth.loginBlocked(ip, time.Now()); wait > 0 {
		s.logRefusal(ip, r.URL.Path, "login temporarily locked")
		log.Printf("linuxlens: auth failure user=%s ip=%s", logField(r.Form.Get("username")), ip)
		seconds := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		http.Error(w, "Too many failed sign-in attempts", http.StatusTooManyRequests)
		return true
	}
	if !s.auth.authenticate(r.Form.Get("username"), r.Form.Get("password")) {
		s.auth.loginFailed(ip, time.Now())
		log.Printf("linuxlens: auth failure user=%s ip=%s", logField(r.Form.Get("username")), ip)
		http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
		return true
	}
	s.auth.loginSucceeded(ip)
	token, err := s.auth.issue()
	if err != nil {
		http.Error(w, "Could not create sign-in session", http.StatusInternalServerError)
		return true
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: s.requestTLS(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return true
}

func logField(v string) string {
	v = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@+-", r) {
			return r
		}
		return '_'
	}, v)
	if v == "" {
		return "-"
	}
	if len(v) > 64 {
		return v[:64]
	}
	return v
}

func (s *Server) serveLogout(w http.ResponseWriter, r *http.Request) bool {
	if !s.auth.enabled() || r.URL.Path != "/logout" {
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	if !sameOrigin(r) {
		http.Error(w, "Request origin rejected", http.StatusForbidden)
		return true
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		s.auth.revoke(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: s.requestTLS(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return true
}

func ipText(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	return ip.String()
}
