// Package server serves the LinuxLens dashboard and JSON API.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxlens/internal/monitor"
)

// Options configure access control and refresh behaviour.
type Options struct {
	Version string
	// Allow lists client networks permitted to use the dashboard. Empty means
	// any client. Loopback clients (SSH tunnels, local reverse proxies) are
	// always allowed.
	Allow []*net.IPNet
	// AllowedHosts are extra Host header names accepted (for example a DNS
	// name or Tailscale MagicDNS name). IP-literal hosts, localhost and the
	// machine's hostname are always accepted. "*" accepts any host.
	AllowedHosts []string
	AuthUser string
	AuthPasswordHash string
	APIToken string
	SessionTTL time.Duration
	VisitorLog bool
	TrustedProxies []*net.IPNet
	DisableLoopback bool
	RequestRate float64
	RequestBurst int
	MaxConcurrent int
	// MinForceInterval limits how often ?refresh=1 can trigger a full collection.
	MinForceInterval time.Duration
	// Interval between background collections.
	Interval time.Duration
}

type dashboardVisit struct {
	IP        string    `json:"ip"`
	PageLoads int       `json:"pageLoads"`
	Browser   string    `json:"browser"`
	Device    string    `json:"device"`
	LastSeen  time.Time `json:"lastSeen"`
}

type historyPoint struct {
	Time     time.Time      `json:"time"`
	CPU      float64        `json:"cpu"`
	Memory   monitor.Memory `json:"memory"`
	DiskUsed float64        `json:"diskUsed"`
}

// Server owns the collector, the latest snapshot and the in-memory history.
type Server struct {
	opts      Options
	collector *monitor.Collector
	assets    fs.FS
	hostname  string
	auth      *authState

	collectMu sync.Mutex
	lastForce time.Time

	mu      sync.RWMutex
	ready   bool
	latest  monitor.Snapshot
	history []historyPoint

	visitsMu sync.Mutex
	visits   map[string]dashboardVisit
	limitMu sync.Mutex
	buckets map[string]requestBucket
	refusalLog map[string]time.Time
	concurrent chan struct{}
	email *emailNotifier
	alertState struct { internet string; power *bool }
}

type requestBucket struct { tokens float64; updated time.Time }

const historySize = 360 // one hour at the default 10 s interval

// New creates a Server. assets must contain index.html, app.js and style.css.
func New(collector *monitor.Collector, assets fs.FS, opts Options) *Server {
	if opts.MinForceInterval <= 0 {
		opts.MinForceInterval = 15 * time.Second
	}
	if opts.Interval <= 0 {
		opts.Interval = 10 * time.Second
	}
	if opts.RequestRate <= 0 { opts.RequestRate = 20 }
	if opts.RequestBurst <= 0 { opts.RequestBurst = 40 }
	if opts.MaxConcurrent <= 0 { opts.MaxConcurrent = 256 }
	host, _ := os.Hostname()
	return &Server{opts: opts, collector: collector, assets: assets, hostname: strings.ToLower(host), visits: map[string]dashboardVisit{}, auth: newAuthState(opts.AuthUser, opts.AuthPasswordHash, opts.APIToken, opts.SessionTTL), email: newEmailNotifier(), buckets: map[string]requestBucket{}, refusalLog: map[string]time.Time{}, concurrent: make(chan struct{}, opts.MaxConcurrent)}
}

// Collect takes one sample and stores it. It reports whether a forced
// collection actually ran (false when throttled).
func (s *Server) Collect(ctx context.Context, force bool) bool {
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	if force {
		if !s.lastForce.IsZero() && time.Since(s.lastForce) < s.opts.MinForceInterval {
			return false
		}
		s.lastForce = time.Now()
	}
	s.collectLocked(ctx, force)
	return true
}

func (s *Server) collectLocked(ctx context.Context, force bool) {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	snap := s.collector.Collect(c, force)
	point := historyPoint{Time: snap.Time, CPU: snap.CPU, Memory: snap.Memory, DiskUsed: -1}
	for _, d := range snap.Disks {
		if d.Mount == "/" && d.Total > 0 {
			point.DiskUsed = 100 * float64(d.Total-d.Free) / float64(d.Total)
		}
	}
	s.mu.Lock()
	s.ready = true
	s.latest = snap
	s.history = append(s.history, point)
	if len(s.history) > historySize {
		s.history = append([]historyPoint(nil), s.history[len(s.history)-historySize:]...)
	}
	s.mu.Unlock()
	s.sendServerAlerts(snap)
}

// sendServerAlerts runs in the service process, so alerts still work when the dashboard
// browser loses the network connection.
func (s *Server) sendServerAlerts(snap monitor.Snapshot) {
	s.mu.Lock()
	oldInternet := s.alertState.internet
	oldPower := s.alertState.power
	s.alertState.internet = snap.Probes.Internet
	online := false
	hasPower := false
	for _, p := range snap.PowerSources { if p.HasOnline { hasPower = true; online = online || p.Online } }
	if hasPower { s.alertState.power = &online }
	s.mu.Unlock()
	temp := 0.0; if snap.Thermal.CPU != nil { temp = snap.Thermal.CPU.Celsius }
	status := fmt.Sprintf("Machine: %s\nOperating system: %s\nLocation: %s\nCPU temperature: %.1f °C\nPackage updates: %d available\nUp since: %s\nKernel: %s\nServer time zone: %s\nLinuxLens version: %s", snap.Host, snap.OS, snap.Location.Place, temp, snap.Packages.Updates, snap.BootTime.Format(time.RFC3339), snap.Kernel, snap.TimeZone, snap.Version)
	if oldInternet != "unreachable" && snap.Probes.Internet == "unreachable" {
		s.collector.TestSoundAlert()
		if err := s.email.send("LinuxLens alert: Internet unreachable", "The server outbound internet probe became unreachable.\n\n"+status); err != nil { log.Printf("linuxlens: internet alert email failed: %v", err) }
	}
	if oldPower != nil && *oldPower && hasPower && !online { if err := s.email.send("LinuxLens alert: Power source offline", "All exposed power sources are offline.\n\n"+status); err != nil { log.Printf("linuxlens: power alert email failed: %v", err) } }
}

// Run collects immediately and then on every interval until ctx ends.
func (s *Server) Run(ctx context.Context) {
	s.collectMu.Lock()
	s.collectLocked(ctx, true)
	s.collectMu.Unlock()
	t := time.NewTicker(s.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Collect(ctx, false)
		}
	}
}

// Handler returns the HTTP handler with security headers and access checks.
func (s *Server) Handler(ctx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh") == "1" {
			if !s.Collect(ctx, true) {
				w.Header().Set("X-LinuxLens-Refresh", "throttled")
			}
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		writeJSON(w, s.latest)
	})
	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		var since time.Time
		if v := r.URL.Query().Get("since"); v != "" {
			if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
				since = time.UnixMilli(ms)
			} else if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
				since = t
			}
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]historyPoint, 0, len(s.history))
		for _, p := range s.history {
			if p.Time.After(since) {
				out = append(out, p)
			}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("/api/visitors", func(w http.ResponseWriter, r *http.Request) {
		if !s.opts.VisitorLog {
			w.Header().Set("X-LinuxLens-Visitor-Log", "off")
			writeJSON(w, []dashboardVisit{})
			return
		}
		s.visitsMu.Lock()
		list := make([]dashboardVisit, 0, len(s.visits))
		for _, v := range s.visits {
			list = append(list, v)
		}
		s.visitsMu.Unlock()
		sort.Slice(list, func(i, j int) bool { return list[i].LastSeen.After(list[j].LastSeen) })
		writeJSON(w, list)
	})
	mux.HandleFunc("/api/health", s.health)
	mux.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { w.Header().Set("Allow", "POST"); http.Error(w, "Method not allowed", http.StatusMethodNotAllowed); return }
		r.Body = http.MaxBytesReader(w, r.Body, 4096); if err := r.ParseForm(); err != nil { http.Error(w, "Invalid account request", 400); return }
		user, password := strings.TrimSpace(r.Form.Get("username")), r.Form.Get("password")
		if len(user) < 2 || len(user) > 64 || len(password) < 8 || len(password) > 72 { http.Error(w, "Username must be 2-64 chars and password 8-72 bytes", 400); return }
		if err := s.auth.changeCredentials(user, password); err != nil { http.Error(w, "Could not save account", 500); return }; writeJSON(w, map[string]string{"status":"updated"})
	})
	mux.HandleFunc("/api/email", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { writeJSON(w, s.email.public()); return }
		if r.Method != http.MethodPost { w.Header().Set("Allow", "POST"); http.Error(w, "Method not allowed", 405); return }
		r.Body=http.MaxBytesReader(w,r.Body,8192); if r.ParseForm()!=nil { http.Error(w,"Invalid email settings",400); return }
		recipients := make([]string, 0, 5); for i := 1; i <= 5; i++ { if v := cleanEmail(r.Form.Get(fmt.Sprintf("recipient%d", i))); v != "" { recipients = append(recipients, v) } }; if len(recipients) == 0 { recipients = []string{cleanEmail(r.Form.Get("to"))} }
		c:=emailConfig{Host:cleanEmail(r.Form.Get("host")),Port:cleanEmail(r.Form.Get("port")),User:cleanEmail(r.Form.Get("user")),Password:r.Form.Get("password"),From:cleanEmail(r.Form.Get("from")),To:strings.Join(recipients, ",")}; if c.Port=="" { c.Port="587" }; if c.Host==""||c.User==""||c.Password==""||c.From==""||c.To=="" { http.Error(w,"SMTP fields and at least one recipient are required",400); return }; s.email.mu.Lock(); err:=s.email.save(c); s.email.mu.Unlock(); if err!=nil { http.Error(w,"Could not save email settings",500); return }; writeJSON(w,map[string]string{"status":"saved"})
	})
	mux.HandleFunc("/api/email-test", func(w http.ResponseWriter, r *http.Request) { if r.Method!=http.MethodPost { http.Error(w,"Method not allowed",405); return }; if err:=s.email.send("LinuxLens test alert","LinuxLens email notifications are configured correctly."); err!=nil { http.Error(w,err.Error(),502); return }; writeJSON(w,map[string]string{"status":"sent"}) })
	mux.HandleFunc("/api/email-alert", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "Method not allowed", 405); return }
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.ParseForm() != nil { http.Error(w, "Invalid alert", 400); return }
		event, detail := strings.TrimSpace(r.Form.Get("event")), strings.TrimSpace(r.Form.Get("detail"))
		if event == "" || detail == "" { http.Error(w, "Event and detail are required", 400); return }
		if err := s.email.send("LinuxLens alert: "+event, detail); err != nil { http.Error(w, err.Error(), 502); return }
		writeJSON(w, map[string]string{"status":"sent"})
	})
	mux.HandleFunc("/api/alert-test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { w.Header().Set("Allow", "POST"); http.Error(w, "Method not allowed", http.StatusMethodNotAllowed); return }
		s.collector.TestSoundAlert()
		writeJSON(w, map[string]string{"status": "started"})
	})
	mux.Handle("/", http.FileServer(http.FS(s.assets)))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		formAction := "none"
		if r.URL.Path == "/login" { formAction = "'self'" }
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action "+formAction)
		h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.requestTLS(r) { h.Set("Strict-Transport-Security", "max-age=31536000") }
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		loginPost := r.URL.Path == "/login" && r.Method == http.MethodPost
		logoutPost := r.URL.Path == "/logout" && r.Method == http.MethodPost
		alertPost := r.URL.Path == "/api/alert-test" && r.Method == http.MethodPost
		accountPost := r.URL.Path == "/api/account" && r.Method == http.MethodPost
		emailPost := (r.URL.Path == "/api/email" || r.URL.Path == "/api/email-test" || r.URL.Path == "/api/email-alert") && r.Method == http.MethodPost
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !loginPost && !logoutPost && !alertPost && !accountPost && !emailPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := s.requestIP(r)
		select {
		case s.concurrent <- struct{}{}:
			defer func(){ <-s.concurrent }()
		default:
			s.logRefusal(ipText(ip), r.URL.Path, "request concurrency limit")
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many concurrent requests", http.StatusTooManyRequests)
			return
		}
		if !s.allowRequest(ip, time.Now()) {
			s.logRefusal(ipText(ip), r.URL.Path, "request rate limit")
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		if !s.clientAllowed(ip) {
			s.logRefusal(ipText(ip), r.URL.Path, "not in LINUXLENS_ALLOW")
			http.Error(w, "LinuxLens: this address is not allowed to view the dashboard. Add it to LINUXLENS_ALLOW in /etc/linuxlens/linuxlens.env.", http.StatusForbidden)
			return
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "LinuxLens: unrecognised host name. Open the dashboard by IP address, or add this name to LINUXLENS_ALLOWED_HOSTS in /etc/linuxlens/linuxlens.env.", http.StatusMisdirectedRequest)
			return
		}
		if s.serveLogin(w, r) || s.serveLogout(w, r) { return }
		authenticated := !s.auth.enabled()
		if s.auth.enabled() {
			if cookie, err := r.Cookie(sessionCookie); err == nil { authenticated = s.auth.valid(cookie.Value, time.Now()) }
			if strings.HasPrefix(r.URL.Path, "/api/") && s.auth.bearerOK(r.Header.Get("Authorization")) { authenticated = true }
			if r.URL.Path == "/api/health" || r.URL.Path == "/style.css" { authenticated = true }
			if !authenticated {
				s.logRefusal(ipText(ip), r.URL.Path, "authentication required")
				if strings.HasPrefix(r.URL.Path, "/api/") {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte("{\"error\":\"authentication required\"}\n"))
				} else { http.Redirect(w, r, "/login", http.StatusSeeOther) }
				return
			}
		} else if s.auth.hasAPIToken && strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/health" && !s.auth.bearerOK(r.Header.Get("Authorization")) {
			s.logRefusal(ipText(ip), r.URL.Path, "API bearer token required")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("{\"error\":\"bearer token required\"}\n"))
			return
		}
		if s.opts.VisitorLog && (r.URL.Path == "/" || r.URL.Path == "/index.html") {
			s.recordVisit(ip, r.UserAgent())
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !s.isReady() {
			h.Set("Retry-After", "2")
			http.Error(w, "LinuxLens is starting; the first reading is not ready yet.", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) isReady() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("encode response: %v", err)
	}
}

// health reports version and data-source status. ?format=text gives one
// line per source for the installer and for humans.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ip := s.requestIP(r)
	full := ip != nil && ip.IsLoopback()
	if s.auth.enabled() {
		if cookie, err := r.Cookie(sessionCookie); err == nil && s.auth.valid(cookie.Value, time.Now()) { full = true }
	}
	if s.auth.bearerOK(r.Header.Get("Authorization")) { full = true }
	if !full {
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}
	s.mu.RLock()
	snap := s.latest
	s.mu.RUnlock()
	if r.URL.Query().Get("format") == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "LinuxLens %s on %s\n", s.opts.Version, snap.Host)
		keys := make([]string, 0, len(snap.Sources))
		for k := range snap.Sources {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			src := snap.Sources[k]
			line := fmt.Sprintf("%-12s %-11s %s", k, src.Status, src.Source)
			if src.Reason != "" {
				line += " | " + src.Reason
			}
			if src.Hint != "" {
				line += " | " + src.Hint
			}
			fmt.Fprintln(w, strings.TrimSpace(line))
		}
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "version": s.opts.Version, "time": snap.Time, "host": snap.Host, "sources": snap.Sources})
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

func (s *Server) requestIP(r *http.Request) net.IP {
	peer := clientIP(r)
	if peer == nil || !s.proxyTrusted(peer) { return peer }
	parse := func(value string) []net.IP {
		var out []net.IP
		for _, part := range strings.Split(value, ",") {
			ip := net.ParseIP(strings.TrimSpace(part))
			if ip == nil { return nil }
			out = append(out, ip)
		}
		return out
	}
	chain := parse(r.Header.Get("X-Forwarded-For"))
	if len(chain) == 0 {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil { return ip }
		return peer
	}
	chain = append(chain, peer)
	for i := len(chain)-1; i >= 0; i-- {
		if !s.proxyTrusted(chain[i]) { return chain[i] }
	}
	return chain[0]
}

func (s *Server) proxyTrusted(ip net.IP) bool {
	for _, n := range s.opts.TrustedProxies { if n != nil && n.Contains(ip) { return true } }
	return false
}

func (s *Server) requestTLS(r *http.Request) bool {
	if r.TLS != nil { return true }
	peer := clientIP(r)
	return peer != nil && s.proxyTrusted(peer) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (s *Server) allowRequest(ip net.IP, now time.Time) bool {
	key := ipText(ip)
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if len(s.buckets) >= 4096 {
		for k, b := range s.buckets { if now.Sub(b.updated) > time.Minute { delete(s.buckets, k) } }
		if len(s.buckets) >= 4096 {
			oldKey := ""; var old time.Time
			for k, b := range s.buckets { if oldKey == "" || b.updated.Before(old) { oldKey, old = k, b.updated } }
			delete(s.buckets, oldKey)
		}
	}
	b := s.buckets[key]
	if b.updated.IsZero() { b.tokens = float64(s.opts.RequestBurst) } else {
		b.tokens += now.Sub(b.updated).Seconds() * s.opts.RequestRate
		if b.tokens > float64(s.opts.RequestBurst) { b.tokens = float64(s.opts.RequestBurst) }
	}
	b.updated = now
	if b.tokens < 1 { s.buckets[key] = b; return false }
	b.tokens--
	s.buckets[key] = b
	return true
}

func (s *Server) logRefusal(ip, path, reason string) {
	now := time.Now()
	s.limitMu.Lock()
	last := s.refusalLog[ip]
	if now.Sub(last) < time.Minute { s.limitMu.Unlock(); return }
	s.refusalLog[ip] = now
	if len(s.refusalLog) > 4096 {
		for key, at := range s.refusalLog { if now.Sub(at) > 10*time.Minute { delete(s.refusalLog, key) } }
		if len(s.refusalLog) > 4096 { for key := range s.refusalLog { delete(s.refusalLog, key); break } }
	}
	s.limitMu.Unlock()
	log.Printf("linuxlens: access refused ip=%s path=%s reason=%s", logField(ip), logField(path), logField(reason))
}

func (s *Server) clientAllowed(ip net.IP) bool {
	if len(s.opts.Allow) == 0 {
		return true
	}
	if ip == nil {
		return false
	}
	if ip.IsLoopback() && !s.opts.DisableLoopback {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range s.opts.Allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// hostAllowed blocks DNS-rebinding: a page on an attacker's domain that
// resolves to this server would send its own domain in the Host header.
func (s *Server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if s.hostname != "" && host == s.hostname {
		return true
	}
	for _, allowed := range s.opts.AllowedHosts {
		allowed = strings.ToLower(strings.TrimSpace(allowed))
		if allowed == "*" || allowed == host || strings.HasPrefix(allowed, "*.") && strings.HasSuffix(host, allowed[1:]) {
			return true
		}
	}
	return false
}

func (s *Server) recordVisit(ip net.IP, ua string) {
	addr := "unknown"
	if ip != nil {
		addr = ip.String()
	}
	browser, device := monitor.ClientDetails(ua)
	key := addr + "\x00" + browser + "\x00" + device
	s.visitsMu.Lock()
	defer s.visitsMu.Unlock()
	v := s.visits[key]
	v.IP, v.Browser, v.Device = addr, browser, device
	v.PageLoads++
	v.LastSeen = time.Now()
	s.visits[key] = v
	if len(s.visits) > 50 {
		oldestKey, oldest := "", time.Time{}
		for k, old := range s.visits {
			if k != key && (oldestKey == "" || old.LastSeen.Before(oldest)) {
				oldestKey, oldest = k, old.LastSeen
			}
		}
		delete(s.visits, oldestKey)
	}
}

// ParseCIDRs parses a comma- or space-separated list of IPs and CIDR ranges.
func ParseCIDRs(list string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, item := range splitList(list) {
		if !strings.Contains(item, "/") {
			if ip := net.ParseIP(item); ip != nil {
				if ip.To4() != nil {
					item += "/32"
				} else {
					item += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("invalid address or range %q in allow list", item)
		}
		out = append(out, n)
	}
	return out, nil
}

func splitList(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// SplitList is exported for flag parsing in main.
func SplitList(list string) []string { return splitList(list) }
