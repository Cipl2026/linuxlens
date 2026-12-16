package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// systemd journal message IDs (sd-messages.h).
const (
	msgUnitFailed  = "be02cf6855d2428ba40df7e9d022f03d"
	msgUnitStarted = "39f53479d3a045ac8e11786248231fbf"
	msgUnitSuccess = "7ad2d189f7e94e70a38c781354912448"
	msgUnitStopped = "9d1aaa27d60140bd96365438aad20286"
)

// collectServices lists failed units with systemctl (over the system D-Bus).
// If that fails, it falls back to unit failures recorded in the journal.
func collectServices(ctx context.Context, now time.Time) ([]ServiceFailure, Source) {
	cmd := exec.CommandContext(ctx, "systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil {
		failures := []ServiceFailure{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) != "" {
				failures = append(failures, classifyService(line))
			}
		}
		return failures, ok("systemctl --failed", now)
	}
	why := firstLine(stderr.String())
	if why == "" {
		why = err.Error()
	}
	reason := "systemctl could not ask systemd for failed units: " + why + "."
	hint := systemctlHint(why)
	failures, jerr := journalFailures(ctx, now)
	if jerr != nil {
		return []ServiceFailure{}, unavailable("systemctl --failed", reason, hint, now)
	}
	return failures, Source{Status: StatusPartial, Source: "systemd journal (unit failures in the last 24 hours)", Reason: reason + " Showing units the journal recorded as failed in the last 24 hours and not restarted since; their current state is not confirmed.", Hint: hint, CollectedAt: now}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

// systemctlHint explains the common causes of systemctl failing for an unprivileged service.
func systemctlHint(stderr string) string {
	l := strings.ToLower(stderr)
	switch {
	case strings.Contains(l, "no such file") || strings.Contains(l, "connection refused"):
		return "Non-root programs reach systemd through the system D-Bus. Check that it is running: systemctl status dbus.socket"
	case strings.Contains(l, "transport endpoint") || strings.Contains(l, "connection reset") || strings.Contains(l, "access denied") || strings.Contains(l, "permission denied"):
		return "The D-Bus daemon refused or dropped the connection. If the unit still uses DynamicUser=yes (installed by an older LinuxLens), re-run the installer: it now uses a fixed unprivileged 'linuxlens' user that dbus-daemon can identify."
	}
	return "Check: sudo journalctl -u linuxlens -n 50 --no-pager"
}

type unitEvent struct {
	Realtime  string `json:"__REALTIME_TIMESTAMP"`
	MessageID string `json:"MESSAGE_ID"`
	Unit      string `json:"UNIT"`
	Message   string `json:"MESSAGE"`
}

// failedFromJournal returns units whose last lifecycle event is a failure.
func failedFromJournal(lines []string) []ServiceFailure {
	type state struct {
		failed bool
		when   int64
		msg    string
	}
	units := map[string]*state{}
	for _, line := range lines {
		var e unitEvent
		if json.Unmarshal([]byte(line), &e) != nil || e.Unit == "" {
			continue
		}
		when, _ := strconv.ParseInt(e.Realtime, 10, 64)
		st := units[e.Unit]
		if st == nil {
			st = &state{}
			units[e.Unit] = st
		}
		if when < st.when {
			continue
		}
		st.when = when
		switch e.MessageID {
		case msgUnitFailed:
			st.failed, st.msg = true, e.Message
		case msgUnitStarted, msgUnitSuccess, msgUnitStopped:
			st.failed = false
		}
	}
	out := []ServiceFailure{}
	for name, st := range units {
		if !st.failed {
			continue
		}
		f := classifyService(name)
		f.Detail = name + " — " + strings.TrimSpace(st.msg) + " (" + time.UnixMicro(st.when).Local().Format("2006-01-02 15:04") + ")"
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func journalFailures(ctx context.Context, now time.Time) ([]ServiceFailure, error) {
	lines, err := command(ctx, "journalctl", "--since=24 hours ago", "--no-pager", "-o", "json", "_PID=1",
		"MESSAGE_ID="+msgUnitFailed, "MESSAGE_ID="+msgUnitStarted, "MESSAGE_ID="+msgUnitSuccess, "MESSAGE_ID="+msgUnitStopped)
	if err != nil {
		return nil, err
	}
	return failedFromJournal(lines), nil
}
