package monitor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sshLine is one sshd log message with its time and process ID.
type sshLine struct {
	When time.Time
	PID  string
	Msg  string
}

const sshJournalLimit = 50000

var (
	sshAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sshFailed   = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(\S*) from (\S+) port (\d+)`)
	sshInvalid  = regexp.MustCompile(`^Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	// Connections that ended before authentication finished. OpenSSH tags these [preauth].
	sshPreauthClose = regexp.MustCompile(`^(?:Connection closed|Disconnected|Connection reset|Received disconnect|Disconnecting) (?:by|from) (?:(invalid|authenticating) user (\S*) )?(\S+) port (\d+).*\[preauth\]`)
	sshMaxAuth      = regexp.MustCompile(`maximum authentication attempts exceeded for (?:invalid user )?(\S*) from (\S+) port (\d+)`)
	sshNegotiate    = regexp.MustCompile(`^Unable to negotiate with (\S+) port (\d+)`)
	sshKey          = regexp.MustCompile(`ssh2:\s*([A-Za-z0-9_-]+)\s+(SHA256:[A-Za-z0-9+/=]+)`)
	tailscaleSSHLogin = regexp.MustCompile(`audit: SSH login: user=(\S+) uid=\d+ from=(\S+) ts_user=(\S+)`)
	syslogSSHD      = regexp.MustCompile(`\ssshd(?:-session)?\[(\d+)\]:\s(.*)$`)
)

// sshConn tracks one sshd connection (one sshd process) so a scanner that
// produces several log lines is counted once.
type sshConn struct {
	ip, port, user, detail string
	when                   time.Time
	accepted, failed       int
	probe                  bool
}

// analyzeSSH turns sshd messages into counts and recent events.
// Successful and failed counts are authentication attempts; probes are
// connections that never got as far as a password or key check (unknown
// users on key-only servers, scanners, failed negotiation).
func analyzeSSH(lines []sshLine, now time.Time) SSHActivity {
	result := SSHActivity{WindowHours: 24, ByIP: []SSHIP{}, Recent: []SSHEvent{}}
	cutoff := now.Add(-24 * time.Hour)
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].When.Before(lines[j].When) })
	conns := map[string]*sshConn{}
	order := []string{}
	byIP := map[string]*SSHIP{}
	ipStat := func(ip string) *SSHIP {
		st := byIP[ip]
		if st == nil {
			st = &SSHIP{IP: ip}
			byIP[ip] = st
		}
		return st
	}
	conn := func(l sshLine, ip, port string) *sshConn {
		key := l.PID
		if key == "" {
			key = ip + ":" + port
		}
		key += "|" + ip
		c := conns[key]
		if c == nil {
			c = &sshConn{ip: ip, port: port, when: l.When}
			conns[key] = c
			order = append(order, key)
		}
		if c.port == "" {
			c.port = port
		}
		return c
	}
	for _, l := range lines {
		if l.When.Before(cutoff) || l.When.After(now.Add(time.Hour)) {
			continue
		}
		msg := strings.TrimSpace(l.Msg)
		switch {
		case sshAccepted.MatchString(msg):
			m := sshAccepted.FindStringSubmatch(msg)
			if net.ParseIP(m[3]) == nil {
				continue
			}
			ev := SSHEvent{Time: l.When.Local().Format("2006-01-02 15:04:05"), Result: "successful", Method: m[1], User: m[2], IP: m[3], SourcePort: m[4]}
			if k := sshKey.FindStringSubmatch(msg); len(k) == 3 {
				ev.KeyType, ev.KeyFingerprint = k[1], k[2]
			}
			conn(l, m[3], m[4]).accepted++
			result.Successful++
			ipStat(m[3]).Successful++
			result.Recent = append(result.Recent, ev)
		case sshFailed.MatchString(msg):
			m := sshFailed.FindStringSubmatch(msg)
			if net.ParseIP(m[3]) == nil {
				continue
			}
			ev := SSHEvent{Time: l.When.Local().Format("2006-01-02 15:04:05"), Result: "failed", Method: m[1], User: m[2], IP: m[3], SourcePort: m[4]}
			if strings.Contains(msg, "invalid user") {
				ev.Detail = "Unknown username"
			}
			conn(l, m[3], m[4]).failed++
			result.Failed++
			ipStat(m[3]).Failed++
			result.Recent = append(result.Recent, ev)
		case sshInvalid.MatchString(msg):
			m := sshInvalid.FindStringSubmatch(msg)
			if net.ParseIP(m[2]) == nil {
				continue
			}
			c := conn(l, m[2], m[3])
			c.probe, c.user, c.detail = true, m[1], "Unknown username"
		case sshPreauthClose.MatchString(msg):
			m := sshPreauthClose.FindStringSubmatch(msg)
			if net.ParseIP(m[3]) == nil {
				continue
			}
			c := conn(l, m[3], m[4])
			c.probe = true
			if c.user == "" {
				c.user = m[2]
			}
			if c.detail == "" {
				if m[1] == "invalid" {
					c.detail = "Unknown username"
				} else if m[1] == "authenticating" {
					c.detail = "Closed during authentication"
				} else {
					c.detail = "Closed before authentication"
				}
			}
		case sshMaxAuth.MatchString(msg):
			m := sshMaxAuth.FindStringSubmatch(msg)
			if net.ParseIP(m[2]) == nil {
				continue
			}
			c := conn(l, m[2], m[3])
			c.probe = true
			if c.user == "" {
				c.user = m[1]
			}
		case sshNegotiate.MatchString(msg):
			m := sshNegotiate.FindStringSubmatch(msg)
			if net.ParseIP(m[1]) == nil {
				continue
			}
			c := conn(l, m[1], m[2])
			c.probe, c.detail = true, "No matching encryption settings"
		}
	}
	for _, key := range order {
		c := conns[key]
		if !c.probe || c.accepted > 0 || c.failed > 0 {
			continue
		}
		result.Probes++
		ipStat(c.ip).Probes++
		detail := c.detail
		if detail == "" {
			detail = "Closed before authentication"
		}
		result.Recent = append(result.Recent, SSHEvent{Time: c.when.Local().Format("2006-01-02 15:04:05"), Result: "probe", User: c.user, IP: c.ip, SourcePort: c.port, Method: "—", Detail: detail})
	}
	for _, st := range byIP {
		result.ByIP = append(result.ByIP, *st)
	}
	sort.Slice(result.ByIP, func(i, j int) bool {
		a, b := result.ByIP[i], result.ByIP[j]
		if a.Failed+a.Probes != b.Failed+b.Probes {
			return a.Failed+a.Probes > b.Failed+b.Probes
		}
		if a.Successful != b.Successful {
			return a.Successful > b.Successful
		}
		return a.IP < b.IP
	})
	if len(result.ByIP) > 50 {
		result.ByIP = result.ByIP[:50]
	}
	sort.SliceStable(result.Recent, func(i, j int) bool { return result.Recent[i].Time > result.Recent[j].Time })
	result.Events = append([]SSHEvent(nil), result.Recent...)
	if len(result.Recent) > 100 {
		result.Recent = result.Recent[:100]
	}
	return result
}

type journalEntry struct {
	Realtime  string          `json:"__REALTIME_TIMESTAMP"`
	PID       string          `json:"_PID"`
	SyslogPID string          `json:"SYSLOG_PID"`
	Message   json.RawMessage `json:"MESSAGE"`
}

// parseJournalJSON parses `journalctl -o json` output.
func parseJournalJSON(lines []string) []sshLine {
	out := make([]sshLine, 0, len(lines))
	for _, line := range lines {
		var e journalEntry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		usec, err := strconv.ParseInt(e.Realtime, 10, 64)
		if err != nil {
			continue
		}
		msg := ""
		if json.Unmarshal(e.Message, &msg) != nil {
			var raw []byte // non-UTF-8 messages are encoded as byte arrays
			var nums []int
			if json.Unmarshal(e.Message, &nums) != nil {
				continue
			}
			for _, n := range nums {
				raw = append(raw, byte(n))
			}
			msg = string(raw)
		}
		pid := e.PID
		if pid == "" {
			pid = e.SyslogPID
		}
		out = append(out, sshLine{When: time.UnixMicro(usec), PID: pid, Msg: msg})
	}
	return out
}

// parseSyslogLines parses sshd lines from auth.log / secure (classic or RFC 3339 timestamps).
func parseSyslogLines(lines []string, now time.Time) []sshLine {
	out := []sshLine{}
	for _, line := range lines {
		m := syslogSSHD.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		when, ok := syslogTime(line, now)
		if !ok {
			continue
		}
		out = append(out, sshLine{When: when, PID: m[1], Msg: m[2]})
	}
	return out
}

func syslogTime(line string, now time.Time) (time.Time, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05-0700"} {
		if t, err := time.Parse(layout, fields[0]); err == nil {
			return t, true
		}
	}
	if len(fields) >= 3 {
		value := strings.Join(fields[:3], " ")
		t, err := time.ParseInLocation("Jan 2 15:04:05 2006", fmt.Sprintf("%s %d", value, now.Year()), now.Location())
		if err == nil {
			if t.After(now.Add(time.Hour)) { // December lines read in January
				t = t.AddDate(-1, 0, 0)
			}
			return t, true
		}
	}
	return time.Time{}, false
}

// journalSSH returns sshd entries from the last 24 hours as JSON lines.
// limited reports that journalctl could not open every journal file, which
// happens when the service lacks the systemd-journal group.
func journalSSH(ctx context.Context) (lines []string, limited bool, err error) {
	args := []string{"--since=24 hours ago", "--no-pager", "-o", "json", "-n", strconv.Itoa(sshJournalLimit),
		"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "+", "_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service"}
	run := func(extra ...string) ([]string, string, error) {
		cmd := exec.CommandContext(ctx, "journalctl", append(extra, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, stderr.String(), err
		}
		text := strings.TrimSpace(string(out))
		if text == "" {
			return []string{}, stderr.String(), nil
		}
		return strings.Split(text, "\n"), stderr.String(), nil
	}
	lines, stderr, err := run("--output-fields=__REALTIME_TIMESTAMP,_PID,SYSLOG_PID,MESSAGE")
	if err != nil { // systemd older than 236 has no --output-fields
		lines, stderr, err = run()
	}
	limited = strings.Contains(stderr, "insufficient permissions") || strings.Contains(stderr, "No journal files were opened")
	return lines, limited, err
}

// journalTailscaleSSH reads successful Tailscale SSH audit events. Tailscale
// SSH is served by tailscaled, so these logins do not appear in sshd logs.
func journalTailscaleSSH(ctx context.Context) ([]string, error) {
	cmd := exec.CommandContext(ctx, "journalctl", "-u", "tailscaled.service", "--since=24 hours ago", "--no-pager", "-o", "json", "-n", strconv.Itoa(sshJournalLimit), "--output-fields=__REALTIME_TIMESTAMP,_PID,SYSLOG_PID,MESSAGE")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=")
	out, err := cmd.Output()
	if err != nil { return nil, err }
	text := strings.TrimSpace(string(out))
	if text == "" { return []string{}, nil }
	return strings.Split(text, "\n"), nil
}

func parseTailscaleSSHJournal(lines []string) []sshLine {
	out := []sshLine{}
	for _, line := range lines {
		var entry journalEntry
		if json.Unmarshal([]byte(line), &entry) != nil { continue }
		usec, err := strconv.ParseInt(entry.Realtime, 10, 64)
		if err != nil { continue }
		msg := ""
		if json.Unmarshal(entry.Message, &msg) != nil { continue }
		m := tailscaleSSHLogin.FindStringSubmatch(msg)
		if len(m) != 4 || net.ParseIP(m[2]) == nil { continue }
		accepted := fmt.Sprintf("Accepted tailscale for %s from %s port 0", m[1], m[2])
		out = append(out, sshLine{When: time.UnixMicro(usec), PID: "tailscale-"+entry.PID, Msg: accepted})
	}
	return out
}

func collectSSH(ctx context.Context, now time.Time) (SSHActivity, Source) {
	journalLines, journalLimited, journalErr := journalSSH(ctx)
	var parsed []sshLine
	source := "systemd journal"
	truncated := false
	if journalErr == nil {
		parsed = parseJournalJSON(journalLines)
		truncated = len(journalLines) >= sshJournalLimit
	}
	tailscaleLines, tailscaleErr := journalTailscaleSSH(ctx)
	tailscaleEvents := []sshLine{}
	if tailscaleErr == nil { tailscaleEvents = parseTailscaleSSHJournal(tailscaleLines); parsed = append(parsed, tailscaleEvents...); if len(tailscaleLines) >= sshJournalLimit { truncated = true } }
	if journalErr != nil || len(parsed) == 0 {
		fileLines, files, fileErr := readSyslogFiles([]string{"/var/log/auth.log*", "/var/log/secure*"}, 64<<20)
		if fileErr == nil {
			if fromFiles := parseSyslogLines(fileLines, now); len(fromFiles) > 0 || journalErr != nil {
				parsed, source = fromFiles, strings.Join(files, ", ")
				truncated = false
			}
		} else if journalErr != nil && tailscaleErr != nil {
			return SSHActivity{WindowHours: 24, ByIP: []SSHIP{}, Recent: []SSHEvent{}}, unavailable("systemd journal / auth.log",
				"LinuxLens could not read sshd messages from the system journal or /var/log/auth.log (or /var/log/secure).",
				"The service needs the systemd-journal group (set in linuxlens.service). Check: sudo journalctl -u linuxlens -n 50", now)
		}
	}
	result := analyzeSSH(parsed, now)
	if len(tailscaleEvents) > 0 {
		if source == "systemd journal" { source = "systemd journal (sshd + Tailscale SSH)" } else { source += " + Tailscale SSH journal" }
	}
	result.Available, result.Source, result.Truncated = true, source, truncated
	src := ok(source, now)
	if journalLimited && source == "systemd journal" {
		src.Status = StatusPartial
		src.Reason = "journalctl could not open every journal file, so some SSH events may be missing."
		src.Hint = "Make sure linuxlens.service has SupplementaryGroups=systemd-journal, then: sudo systemctl restart linuxlens"
	} else if truncated {
		src.Status = StatusPartial
		src.Reason = fmt.Sprintf("More than %d sshd log entries in 24 hours; counts cover only the most recent ones.", sshJournalLimit)
	}
	return result, src
}

// readSyslogFiles reads matching files newest first (by modification time),
// decompressing .gz, until maxBytes have been read.
func readSyslogFiles(patterns []string, maxBytes int64) ([]string, []string, error) {
	var files []string
	for _, p := range patterns {
		m, _ := filepath.Glob(p)
		files = append(files, m...)
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no log files found")
	}
	type fileAge struct {
		path string
		mod  time.Time
	}
	ages := []fileAge{}
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) < 49*time.Hour {
			ages = append(ages, fileAge{f, info.ModTime()})
		}
	}
	sort.Slice(ages, func(i, j int) bool { return ages[i].mod.After(ages[j].mod) })
	lines, used := []string{}, []string{}
	remaining := maxBytes
	readable := false
	for _, fa := range ages {
		if remaining <= 0 {
			break
		}
		f, err := os.Open(fa.path)
		if err != nil {
			continue
		}
		var r io.Reader = f
		if strings.HasSuffix(fa.path, ".gz") {
			gz, err := gzip.NewReader(f)
			if err != nil {
				f.Close()
				continue
			}
			r = gz
		}
		readable = true
		used = append(used, fa.path)
		scanner := bufio.NewScanner(io.LimitReader(r, remaining))
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			remaining -= int64(len(line) + 1)
			if strings.Contains(line, "sshd") {
				lines = append(lines, line)
			}
		}
		f.Close()
	}
	if !readable {
		return nil, nil, fmt.Errorf("log files are not readable")
	}
	return lines, used, nil
}
