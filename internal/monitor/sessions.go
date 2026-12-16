package monitor

import (
	"context"
	"regexp"
	"strings"
	"time"
)

var sessionSource = regexp.MustCompile(`\(([^)]+)\)\s*$`)

// parseWho parses `who -u` output (C locale: NAME LINE DATE TIME IDLE PID (COMMENT)).
func parseWho(lines []string) []Session {
	sessions := make([]Session, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		session := Session{User: fields[0], Terminal: fields[1], LoginTime: fields[2] + " " + fields[3], Idle: fields[4], PID: fields[5], Processes: []SessionProcess{}}
		if match := sessionSource.FindStringSubmatch(line); len(match) == 2 {
			session.Source = match[1]
		}
		switch session.Idle {
		case ".":
			session.Idle = "Under 1 min"
		case "old":
			session.Idle = "Over 24 hours"
		}
		sessions = append(sessions, session)
	}
	return sessions
}

// parseLoginctlShow parses `loginctl show-session` key=value output.
func parseLoginctlShow(lines []string) (Session, bool) {
	kv := map[string]string{}
	for _, line := range lines {
		if k, v, found := strings.Cut(line, "="); found {
			kv[k] = v
		}
	}
	if kv["Name"] == "" || (kv["Class"] != "" && kv["Class"] != "user") || kv["State"] == "closing" {
		return Session{}, false
	}
	terminal := kv["TTY"]
	if terminal == "" {
		terminal = kv["Type"]
	}
	return Session{User: kv["Name"], Terminal: terminal, LoginTime: kv["Timestamp"], Idle: "—", PID: kv["Leader"], Source: kv["RemoteHost"], Processes: []SessionProcess{}}, true
}

func collectSessions(ctx context.Context, procs []procInfo, uptime float64, now time.Time) ([]Session, Source) {
	var sessions []Session
	source := "who -u (utmp)"
	lines, whoErr := command(ctx, "who", "-u")
	if whoErr == nil {
		sessions = parseWho(lines)
	}
	// Newer distributions are moving login records from utmp to systemd-logind.
	if whoErr != nil || len(sessions) == 0 {
		if ids, err := command(ctx, "loginctl", "list-sessions", "--no-legend", "--no-pager"); err == nil {
			source = "loginctl (systemd-logind)"
			sessions = []Session{}
			for _, row := range ids {
				f := strings.Fields(row)
				if len(f) == 0 {
					continue
				}
				out, err := command(ctx, "loginctl", "show-session", f[0], "-p", "Name", "-p", "TTY", "-p", "RemoteHost", "-p", "Timestamp", "-p", "Leader", "-p", "Type", "-p", "Class", "-p", "State")
				if err != nil {
					continue
				}
				if s, ok := parseLoginctlShow(out); ok {
					sessions = append(sessions, s)
				}
			}
		} else if whoErr != nil {
			return []Session{}, unavailable("who / loginctl", "Neither who nor loginctl could list login sessions.", "Check that /run/utmp is readable or that systemd-logind is running.", now)
		}
	}
	for i := range sessions {
		if strings.HasPrefix(sessions[i].Terminal, "pts/") || strings.HasPrefix(sessions[i].Terminal, "tty") {
			sessions[i].ProcessesAvailable = true
			sessions[i].Processes = terminalProcesses(procs, sessions[i].Terminal, uptime)
		}
	}
	return sessions, ok(source, now)
}
