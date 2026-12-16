package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"linuxlens/deploy"
	"linuxlens/internal/monitor"
)

func newTestServer(t *testing.T, opts Options) (*Server, http.Handler) {
	t.Helper()
	assets := fstest.MapFS{"index.html": {Data: []byte("<!doctype html>ok")}, "app.js": {Data: []byte("")}}
	s := New(monitor.NewCollector(monitor.Config{Probes: false}), assets, opts)
	s.Collect(context.Background(), false)
	return s, s.Handler(context.Background())
}

func do(h http.Handler, method, target, remote, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = remote
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHostCheckBlocksRebinding(t *testing.T) {
	_, h := newTestServer(t, Options{AllowedHosts: []string{"monitor.example.com", "*.tail1234.ts.net"}})
	cases := map[string]int{
		"203.0.113.5:9070":         200,
		"[2001:db8::1]:9070":       200,
		"localhost:9070":           200,
		"monitor.example.com":      200,
		"box.tail1234.ts.net:9070": 200,
		"evil.example.net:9070":    http.StatusMisdirectedRequest,
		"monitor.example.com.evil": http.StatusMisdirectedRequest,
		"":                         http.StatusMisdirectedRequest,
	}
	for host, want := range cases {
		if got := do(h, "GET", "/api/snapshot", "192.0.2.1:5000", host).Code; got != want {
			t.Errorf("Host %q: status %d, want %d", host, got, want)
		}
	}
}

func TestAllowList(t *testing.T) {
	nets, err := ParseCIDRs("203.0.113.5, 100.64.0.0/10 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	_, h := newTestServer(t, Options{Allow: nets})
	cases := map[string]int{
		"203.0.113.5:1":   200,
		"100.101.1.2:1":   200,
		"[2001:db8::9]:1": 200,
		"127.0.0.1:1":     200, // SSH tunnel
		"[::1]:1":         200,
		"203.0.113.6:1":   http.StatusForbidden,
		"[2001:db9::1]:1": http.StatusForbidden,
	}
	for remote, want := range cases {
		if got := do(h, "GET", "/", remote, "203.0.113.1").Code; got != want {
			t.Errorf("client %s: status %d, want %d", remote, got, want)
		}
	}
	if _, err := ParseCIDRs("not-an-ip"); err == nil {
		t.Error("invalid entry accepted")
	}
}

func TestMethodAndHeaders(t *testing.T) {
	_, h := newTestServer(t, Options{})
	if got := do(h, "POST", "/api/snapshot", "192.0.2.1:1", "192.0.2.2").Code; got != http.StatusMethodNotAllowed {
		t.Errorf("POST status %d", got)
	}
	w := do(h, "GET", "/api/snapshot", "192.0.2.1:1", "192.0.2.2")
	if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", w.Header())
	}
	var snap monitor.Snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatalf("snapshot JSON: %v", err)
	}
}

func TestForcedRefreshIsThrottled(t *testing.T) {
	_, h := newTestServer(t, Options{MinForceInterval: time.Hour})
	first := do(h, "GET", "/api/snapshot?refresh=1", "192.0.2.1:1", "192.0.2.2")
	second := do(h, "GET", "/api/snapshot?refresh=1", "192.0.2.1:1", "192.0.2.2")
	if first.Header().Get("X-LinuxLens-Refresh") != "" || second.Header().Get("X-LinuxLens-Refresh") != "throttled" {
		t.Errorf("throttle headers: %q then %q", first.Header().Get("X-LinuxLens-Refresh"), second.Header().Get("X-LinuxLens-Refresh"))
	}
}

func TestHistorySince(t *testing.T) {
	s, h := newTestServer(t, Options{})
	s.Collect(context.Background(), false)
	var all []historyPoint
	json.Unmarshal(do(h, "GET", "/api/history", "192.0.2.1:1", "192.0.2.2").Body.Bytes(), &all)
	if len(all) != 2 {
		t.Fatalf("history len %d, want 2", len(all))
	}
	var newer []historyPoint
	target := "/api/history?since=" + all[0].Time.Format(time.RFC3339Nano)
	json.Unmarshal(do(h, "GET", target, "192.0.2.1:1", "192.0.2.2").Body.Bytes(), &newer)
	if len(newer) != 1 {
		t.Errorf("since filter returned %d points, want 1", len(newer))
	}
}

func TestHealthText(t *testing.T) {
	_, h := newTestServer(t, Options{Version: "v9.9.9"})
	body := do(h, "GET", "/api/health?format=text", "127.0.0.1:1", "127.0.0.1").Body.String()
	if !strings.HasPrefix(body, "LinuxLens v9.9.9") {
		t.Errorf("health text: %q", body)
	}
}

func TestVisitorLogIsBounded(t *testing.T) {
	s, h := newTestServer(t, Options{})
	for i := 0; i < 80; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2." + string(rune('0'+i%10)) + string(rune('0'+i/10)) + ":1"
		r.Host = "192.0.2.1"
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if len(s.visits) > 50 {
		t.Errorf("visits = %d, want <= 50", len(s.visits))
	}
}

func TestUnitFile(t *testing.T) {
	for _, want := range []string{"EnvironmentFile=-/etc/linuxlens/linuxlens.env", "ExecStart=/usr/local/bin/linuxlens\n", "SupplementaryGroups=systemd-journal adm", "ProtectHome=read-only", "User=linuxlens", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "CapabilityBoundingSet=\n", "RemoveIPC=yes"} {
		if !strings.Contains(deploy.Unit, want) {
			t.Errorf("unit file missing %q", want)
		}
	}
	if strings.Contains(deploy.Unit, "\nDynamicUser=yes") {
		t.Error("DynamicUser breaks systemctl over classic dbus-daemon; use the static linuxlens user")
	}
	if strings.Contains(deploy.Unit, "0.0.0.0") {
		t.Error("unit file must not hardcode a listen address; it comes from linuxlens.env")
	}
}

func TestNotReadyReturns503(t *testing.T) {
	s := New(monitor.NewCollector(monitor.Config{}), fstest.MapFS{"index.html": {Data: []byte("x")}}, Options{})
	h := s.Handler(context.Background())
	if got := do(h, "GET", "/api/snapshot", "127.0.0.1:1", "127.0.0.1").Code; got != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503 before the first collection", got)
	}
	if got := do(h, "GET", "/", "127.0.0.1:1", "127.0.0.1").Code; got != 200 {
		t.Errorf("page status %d, want 200 while starting", got)
	}
}
