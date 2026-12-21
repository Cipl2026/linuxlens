package monitor

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseTailscaleSSHJournal(t *testing.T) {
	lines := []string{
		`{"__REALTIME_TIMESTAMP":"1797858499000000","_PID":"1234","MESSAGE":"audit: SSH login: user=ubuntu uid=1000 from=100.126.30.8 ts_user=Cipl2026@github node=kumars-macbook-pro.tail48260a.ts.net."}`,
		`{"__REALTIME_TIMESTAMP":"1797858499000000","_PID":"1234","MESSAGE":"ssh-session: access granted but not an audit event"}`,
		`not json`,
	}
	got := parseTailscaleSSHJournal(lines)
	if len(got) != 1 || !strings.Contains(got[0].Msg, "Accepted tailscale for ubuntu from 100.126.30.8") {
		t.Fatalf("unexpected Tailscale SSH events: %+v", got)
	}
	activity := analyzeSSH(got, time.UnixMicro(1797858499000000))
	if activity.Successful != 1 || len(activity.Events) != 1 || activity.Events[0].Method != "tailscale" {
		t.Fatalf("Tailscale SSH login was not counted: %+v", activity)
	}
}

func readFixture(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestAnalyzeSSHClassicSyslog(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.Local)
	lines := parseSyslogLines(readFixture(t, "auth.log"), now)
	got := analyzeSSH(lines, now)
	if got.Successful != 2 {
		t.Errorf("successful = %d, want 2", got.Successful)
	}
	if got.Failed != 3 {
		t.Errorf("failed = %d, want 3 (two attempts on one connection, one on another)", got.Failed)
	}
	// admin invalid user, root closed during auth, negotiation failure, bare preauth close.
	if got.Probes != 4 {
		t.Errorf("probes = %d, want 4", got.Probes)
	}
	if len(got.Recent) != 9 {
		t.Errorf("recent events = %d, want 9", len(got.Recent))
	}
	if got.Recent[0].User != "ops" || got.Recent[0].IP != "2001:db8::20" {
		t.Errorf("most recent event = %+v, want ops from 2001:db8::20", got.Recent[0])
	}
	for _, e := range got.Recent {
		if e.Result == "successful" && e.User == "deploy" && (e.KeyType != "ED25519" || e.KeyFingerprint != "SHA256:abcDEF123+/xyz") {
			t.Errorf("key details not parsed: %+v", e)
		}
	}
	var attacker *SSHIP
	for i := range got.ByIP {
		if got.ByIP[i].IP == "198.51.100.7" {
			attacker = &got.ByIP[i]
		}
	}
	if attacker == nil || attacker.Probes != 2 {
		t.Errorf("198.51.100.7 = %+v, want 2 probes", attacker)
	}
}

func TestAnalyzeSSHWindowAndOrder(t *testing.T) {
	now := time.Date(2026, 12, 16, 8, 30, 0, 0, time.Local) // 08:00-08:30 on the 15th is outside 24 h
	got := analyzeSSH(parseSyslogLines(readFixture(t, "auth.log"), now), now)
	if got.Successful != 1 {
		t.Errorf("successful in window = %d, want 1 (only 09:00)", got.Successful)
	}
	// Lines given out of order (newer file read first) must still sort newest first.
	lines := []sshLine{
		{When: now.Add(-time.Minute), PID: "2", Msg: "Accepted password for b from 192.0.2.2 port 2 ssh2"},
		{When: now.Add(-time.Hour), PID: "1", Msg: "Accepted password for a from 192.0.2.1 port 1 ssh2"},
	}
	got = analyzeSSH([]sshLine{lines[1], lines[0]}, now)
	if got.Recent[0].User != "b" {
		t.Errorf("first event user = %s, want b", got.Recent[0].User)
	}
}

func TestParseSyslogRFC3339AndSSHDSession(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	lines := parseSyslogLines(readFixture(t, "auth-rfc3339.log"), now)
	if len(lines) != 3 {
		t.Fatalf("parsed %d lines, want 3", len(lines))
	}
	got := analyzeSSH(lines, now)
	if got.Successful != 1 || got.Probes != 1 || got.Failed != 0 {
		t.Errorf("got %d/%d/%d, want 1 successful, 0 failed, 1 probe", got.Successful, got.Failed, got.Probes)
	}
}

func TestSyslogTimeYearRollover(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)
	when, ok := syslogTime("Dec 31 23:50:00 host sshd[1]: x", now)
	if !ok || when.Year() != 2026 {
		t.Errorf("got %v, want a time in 2026", when)
	}
}

func TestParseJournalJSON(t *testing.T) {
	lines := []string{
		`{"__REALTIME_TIMESTAMP":"1797321600000000","_PID":"77","MESSAGE":"Accepted publickey for deploy from 192.0.2.10 port 1 ssh2"}`,
		`{"__REALTIME_TIMESTAMP":"1797321601000000","SYSLOG_PID":"78","MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114,32,120,32,102,114,111,109,32,49,57,50,46,48,46,50,46,49,49,32,112,111,114,116,32,50]}`,
		`not json`,
	}
	got := parseJournalJSON(lines)
	if len(got) != 2 {
		t.Fatalf("parsed %d entries, want 2", len(got))
	}
	if got[0].PID != "77" || got[1].PID != "78" || got[1].Msg != "Invalid user x from 192.0.2.11 port 2" {
		t.Errorf("unexpected entries: %+v", got)
	}
	if got[0].When.Unix() != 1797321600 {
		t.Errorf("time = %v", got[0].When)
	}
}
