package monitor

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// procInfo is what LinuxLens reads about one process from /proc.
type procInfo struct {
	PID   string
	Name  string
	User  string
	State string
	RSS   uint64
	TTY   string  // e.g. pts/0, tty1; empty when none
	Start float64 // seconds after boot
}

const clockTicks = 100 // USER_HZ is 100 on every Linux architecture Go supports

func scanProcesses(users map[string]string) []procInfo {
	entries, _ := os.ReadDir("/proc")
	out := make([]procInfo, 0, len(entries))
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		p := procInfo{PID: entry.Name()}
		for _, line := range strings.Split(read("/proc/"+p.PID+"/status"), "\n") {
			v := strings.Fields(line)
			if len(v) < 2 {
				continue
			}
			switch v[0] {
			case "Name:":
				p.Name = strings.Join(v[1:], " ")
			case "VmRSS:":
				p.RSS = number(v[1]) * 1024
			case "Uid:":
				if name, ok := users[v[1]]; ok {
					p.User = name
				} else {
					p.User = v[1]
				}
			}
		}
		if p.Name == "" {
			continue
		}
		if state, tty, start, ok := parseStat(read("/proc/" + p.PID + "/stat")); ok {
			p.State, p.TTY, p.Start = state, tty, start
		}
		out = append(out, p)
	}
	return out
}

// parseStat reads state, controlling terminal and start time from /proc/<pid>/stat.
func parseStat(stat string) (state, tty string, start float64, ok bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return "", "", 0, false
	}
	f := strings.Fields(stat[end+1:])
	if len(f) < 20 {
		return "", "", 0, false
	}
	nr, _ := strconv.ParseInt(f[4], 10, 64)
	ticks, _ := strconv.ParseFloat(f[19], 64)
	return f[0], ttyName(nr), ticks / clockTicks, true
}

// ttyName converts a tty_nr device number into a name like "pts/3".
func ttyName(nr int64) string {
	if nr <= 0 {
		return ""
	}
	major := (nr >> 8) & 0xfff
	minor := (nr & 0xff) | ((nr >> 12) & 0xfff00)
	switch {
	case major >= 136 && major <= 143:
		return "pts/" + strconv.FormatInt((major-136)*256+minor, 10)
	case major == 4 && minor < 64:
		return "tty" + strconv.FormatInt(minor, 10)
	case major == 4:
		return "ttyS" + strconv.FormatInt(minor-64, 10)
	}
	return ""
}

func formatElapsed(seconds float64) string {
	if seconds < 0 {
		return "—"
	}
	s := int64(seconds)
	d, h, m, sec := s/86400, s%86400/3600, s%3600/60, s%60
	if d > 0 {
		return fmt.Sprintf("%dd %02d:%02d", d, h, m)
	}
	return fmt.Sprintf("%02d:%02d:%02d", h, m, sec)
}

func summarizeProcesses(s *Snapshot, procs []procInfo) {
	sorted := append([]procInfo(nil), procs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RSS > sorted[j].RSS })
	for i := 0; i < len(sorted) && i < 12; i++ {
		p := sorted[i]
		s.Processes = append(s.Processes, Process{PID: p.PID, Name: p.Name, User: p.User, RSS: p.RSS})
	}
	groups := map[string]*ProcessGroup{}
	for _, p := range procs {
		g := groups[p.Name]
		if g == nil {
			g = &ProcessGroup{Name: p.Name}
			groups[p.Name] = g
		}
		g.Count++
		g.RSS += p.RSS
	}
	for _, g := range groups {
		s.ProcessGroups = append(s.ProcessGroups, *g)
	}
	sort.Slice(s.ProcessGroups, func(i, j int) bool { return s.ProcessGroups[i].RSS > s.ProcessGroups[j].RSS })
	if len(s.ProcessGroups) > 12 {
		s.ProcessGroups = s.ProcessGroups[:12]
	}
}

// terminalProcesses lists processes attached to a terminal, without arguments.
func terminalProcesses(procs []procInfo, tty string, uptime float64) []SessionProcess {
	out := []SessionProcess{}
	for _, p := range procs {
		if p.TTY != tty {
			continue
		}
		out = append(out, SessionProcess{PID: p.PID, User: p.User, State: p.State, Elapsed: formatElapsed(uptime - p.Start), Command: p.Name})
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := strconv.Atoi(out[i].PID)
		b, _ := strconv.Atoi(out[j].PID)
		return a < b
	})
	return out
}
