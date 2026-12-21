package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseAccessLine(t *testing.T) {
	lines := readFixture(t, "access.log")
	rec, ok := parseAccessLine(lines[0])
	if !ok || rec.IP != "203.0.113.40" || rec.Path != "/index.html" || rec.Status != 200 {
		t.Fatalf("got %+v %v", rec, ok)
	}
	if rec, ok := parseAccessLine(lines[6]); !ok || rec.UA != "" || rec.Status != 304 {
		t.Errorf("common-format line: %+v %v", rec, ok)
	}
	if _, ok := parseAccessLine("not a log line"); ok {
		t.Error("garbage parsed")
	}
}

func TestWebTrackerIncremental(t *testing.T) {
	if _, _, ok := fileID(mustStat(t, ".")); !ok {
		t.Skip("file IDs unavailable on this platform")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	data, err := os.ReadFile("testdata/access.log")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	w := newWebTracker([]string{filepath.Join(dir, "access.log*")})
	w.update(now)
	sum, src := w.summary(now)
	if src.Status != StatusOK {
		t.Fatalf("status %s: %s", src.Status, src.Reason)
	}
	if sum.TotalRequests != 5 || sum.Errors4xx != 1 || sum.Errors5xx != 1 || sum.Automated != 1 {
		t.Errorf("got total=%d 4xx=%d 5xx=%d automated=%d, want 5/1/1/1", sum.TotalRequests, sum.Errors4xx, sum.Errors5xx, sum.Automated)
	}
	if sum.ByIP[0].IP != "203.0.113.40" || sum.ByIP[0].Browser != "Safari" {
		t.Errorf("top IP = %+v", sum.ByIP[0])
	}

	// Appending a line is read once; a partial line waits for its newline.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`192.0.2.9 - - [15/Dec/2026:11:00:00 +0000] "GET /new HTTP/1.1" 200 1 "-" "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0"` + "\n")
	f.WriteString(`192.0.2.9 - - [15/Dec/2026:11:00:01 +0000] "GET /half`)
	f.Close()
	w.update(now)
	w.update(now)
	sum, _ = w.summary(now)
	if sum.TotalRequests != 6 {
		t.Errorf("after append total = %d, want 6", sum.TotalRequests)
	}
	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(` HTTP/1.1" 200 1 "-" "Mozilla/5.0 Chrome/120.0"` + "\n")
	f.Close()
	w.update(now)
	sum, _ = w.summary(now)
	if sum.TotalRequests != 7 {
		t.Errorf("after completing partial line total = %d, want 7", sum.TotalRequests)
	}

	// Rotation: old file renamed, new file created.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(`192.0.2.10 - - [15/Dec/2026:11:30:00 +0000] "GET /after-rotate HTTP/1.1" 200 1 "-" "curl/8.0"`+"\n"), 0o644)
	w.update(now)
	sum, _ = w.summary(now)
	if sum.TotalRequests != 8 {
		t.Errorf("after rotation total = %d, want 8", sum.TotalRequests)
	}

	// The window moves: a day later everything has aged out.
	w.update(now.Add(25 * time.Hour))
	sum, _ = w.summary(now.Add(25 * time.Hour))
	if sum.TotalRequests != 0 {
		t.Errorf("after 25h total = %d, want 0", sum.TotalRequests)
	}
}

func TestWebTrackerMissingLogs(t *testing.T) {
	w := newWebTracker([]string{filepath.Join(t.TempDir(), "nope*.log")})
	w.update(time.Now())
	if _, src := w.summary(time.Now()); src.Status != StatusUnavailable {
		t.Errorf("status = %s, want unavailable", src.Status)
	}
}

func mustStat(t *testing.T, p string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestClientDetailsAndAutomation(t *testing.T) {
	cases := []struct{ ua, browser, device string }{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Edg/120.0", "Edge", "Desktop/other · Windows"},
		{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36", "Chrome", "Mobile · Android"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Bot / script", "Desktop/other · Unknown OS"},
		{"curl/8.4.0", "curl", "Desktop/other · Unknown OS"},
	}
	for _, c := range cases {
		b, d := ClientDetails(c.ua)
		if b != c.browser || d != c.device {
			t.Errorf("%q: got %s / %s, want %s / %s", c.ua, b, d, c.browser, c.device)
		}
	}
	if IsAutomated("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1.15") {
		t.Error("Safari flagged as automated")
	}
}

func TestProbeSignals(t *testing.T) {
	cases := []struct{ request, want string }{
		{`GET /.env HTTP/1.1`, "scanner path"},
		{`GET /a/../etc/passwd HTTP/1.1`, "path traversal"},
		{`GET /search?q=%3Cscript%3E HTTP/1.1`, "XSS pattern"},
		{`GET /?id=1%20UNION%20SELECT%20x HTTP/1.1`, "SQL injection pattern"},
		{`GET /normal HTTP/1.1`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.request, func(t *testing.T) {
			got := probeSignals(tc.request)
			found := false
			for _, signal := range got { if signal == tc.want { found = true } }
			if tc.want == "" && len(got) == 0 { return }
			if !found { t.Fatalf("signals %v do not include %q", got, tc.want) }
		})
	}
}
