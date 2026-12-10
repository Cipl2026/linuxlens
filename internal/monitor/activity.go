package monitor

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type SSHEvent struct {
	Time          string `json:"time"`
	User          string `json:"user"`
	IP            string `json:"ip"`
	SourcePort    string `json:"sourcePort"`
	Result        string `json:"result"`
	Method        string `json:"method"`
	KeyType       string `json:"keyType"`
	KeyFingerprint string `json:"keyFingerprint"`
}
type SSHIP struct {
	IP         string `json:"ip"`
	Successful int    `json:"successful"`
	Failed     int    `json:"failed"`
}
type SSHActivity struct {
	Available   bool       `json:"available"`
	WindowHours int        `json:"windowHours"`
	Successful  int        `json:"successful"`
	Failed      int        `json:"failed"`
	ByIP        []SSHIP    `json:"byIP"`
	Recent      []SSHEvent `json:"recent"`
}
type WebIP struct {
	IP        string `json:"ip"`
	Requests  int    `json:"requests"`
	Errors4xx int    `json:"errors4xx"`
	Errors5xx int    `json:"errors5xx"`
	Browser   string `json:"browser"`
	Device    string `json:"device"`
}
type WebActivity struct {
	Available     bool     `json:"available"`
	WindowHours   int      `json:"windowHours"`
	TotalRequests int      `json:"totalRequests"`
	Errors4xx     int      `json:"errors4xx"`
	Errors5xx     int      `json:"errors5xx"`
	ByIP          []WebIP  `json:"byIP"`
	Sources       []string `json:"sources"`
}
type ActivityData struct {
	SSH     SSHActivity
	Web     WebActivity
	Notices []string
}

var acceptedSSH = regexp.MustCompile(`Accepted ([^ ]+) for ([^ ]+) from ([^ ]+)`)
var failedSSH = regexp.MustCompile(`Failed ([^ ]+) for (?:invalid user )?([^ ]+) from ([^ ]+)`)
var sshSourcePort = regexp.MustCompile(`\bport ([0-9]+)\b`)
var sshKeyFingerprint = regexp.MustCompile(`ssh2:\s*([A-Za-z0-9_-]+)\s+(SHA256:[A-Za-z0-9+/=]+)`)
var accessLogLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^]]+)\] "[^"]*" (\d{3})\b(?: \d+ "[^"]*" "([^"]*)")?`)

func collectActivity(ctx context.Context) ActivityData {
	data := ActivityData{Notices: []string{}}
	data.SSH = collectSSH(ctx, &data.Notices)
	data.Web = collectWeb(&data.Notices)
	return data
}

func collectSSH(ctx context.Context, notices *[]string) SSHActivity {
	result := SSHActivity{WindowHours: 24, ByIP: []SSHIP{}, Recent: []SSHEvent{}}
	lines, err := command(ctx, "journalctl", "--since=24 hours ago", "--no-pager", "-o", "short-iso", "-n", "10000", "-u", "ssh.service", "-u", "sshd.service")
	if err != nil || !hasSSHRecords(lines) {
		if authLines, authErr := readAuthLogs(); authErr == nil && hasSSHRecords(authLines) {
			lines = authLines
		} else if err != nil {
			*notices = append(*notices, "SSH authentication history unavailable: LinuxLens could not read ssh.service/sshd.service from the system journal or /var/log/auth.log.")
			return result
		}
	}
	result.Available = true
	byIP := map[string]*SSHIP{}
	for _, line := range lines {
		var event SSHEvent
		var match []string
		switch {
		case acceptedSSH.MatchString(line):
			match = acceptedSSH.FindStringSubmatch(line)
			event.Result = "successful"
			event.Method = match[1]
			event.User = match[2]
			event.IP = match[3]
		case failedSSH.MatchString(line):
			match = failedSSH.FindStringSubmatch(line)
			event.Result = "failed"
			event.Method = match[1]
			event.User = match[2]
			event.IP = match[3]
		default:
			continue
		}
		if port := sshSourcePort.FindStringSubmatch(line); len(port) == 2 {
			event.SourcePort = port[1]
		}
		if key := sshKeyFingerprint.FindStringSubmatch(line); len(key) == 3 {
			event.KeyType = key[1]
			event.KeyFingerprint = key[2]
		}
		if net.ParseIP(event.IP) == nil {
			continue
		}
		stamp, recent := sshLineTime(line, time.Now())
		if !recent {
			continue
		}
		event.Time = stamp
		if event.Result == "successful" {
			result.Successful++
		} else {
			result.Failed++
		}
		stat := byIP[event.IP]
		if stat == nil {
			stat = &SSHIP{IP: event.IP}
			byIP[event.IP] = stat
		}
		if event.Result == "successful" {
			stat.Successful++
		} else {
			stat.Failed++
		}
		result.Recent = append(result.Recent, event)
	}
	for _, stat := range byIP {
		result.ByIP = append(result.ByIP, *stat)
	}
	sort.Slice(result.ByIP, func(i, j int) bool {
		a, b := result.ByIP[i], result.ByIP[j]
		if a.Failed != b.Failed {
			return a.Failed > b.Failed
		}
		return a.Successful > b.Successful
	})
	if len(result.ByIP) > 50 {
		result.ByIP = result.ByIP[:50]
	}
	if len(result.Recent) > 100 {
		result.Recent = result.Recent[len(result.Recent)-100:]
	}
	for i, j := 0, len(result.Recent)-1; i < j; i, j = i+1, j-1 {
		result.Recent[i], result.Recent[j] = result.Recent[j], result.Recent[i]
	}
	return result
}

func hasSSHRecords(lines []string) bool {
	for _, line := range lines {
		if acceptedSSH.MatchString(line) || failedSSH.MatchString(line) {
			return true
		}
	}
	return false
}

func collectWeb(notices *[]string) WebActivity {
	result := WebActivity{WindowHours: 24, ByIP: []WebIP{}, Sources: []string{}}
	patterns := []string{"/var/log/nginx/access.log*", "/var/log/apache2/access.log*", "/var/log/httpd/access_log*"}
	files := []string{}
	seen := map[string]bool{}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, path := range matches {
			if !seen[path] {
				files = append(files, path)
				seen[path] = true
			}
		}
	}
	if len(files) == 0 {
		*notices = append(*notices, "HTTP request counts unavailable: no readable Nginx or Apache access log was found in standard log locations.")
		return result
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	counts := map[string]*WebIP{}
	clientFacts := map[string]map[string]int{}
	bytesRead := int64(0)
	foundReadable := false
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.ModTime().Before(cutoff) {
			continue
		}
		if bytesRead >= 32<<20 {
			break
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		var reader io.Reader = f
		if strings.HasSuffix(path, ".gz") {
			gz, e := gzip.NewReader(f)
			if e != nil {
				f.Close()
				continue
			}
			defer gz.Close()
			reader = gz
		}
		// Limit total decompressed input across all files to avoid unbounded memory/CPU on huge logs.
		remaining := (32 << 20) - bytesRead
		limited := io.LimitReader(reader, remaining)
		foundReadable = true
		result.Sources = append(result.Sources, filepath.Base(path))
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			bytesRead += int64(len(line))
			m := accessLogLine.FindStringSubmatch(line)
			if len(m) != 4 {
				continue
			}
			ip := m[1]
			if net.ParseIP(ip) == nil {
				continue
			}
			stamp, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
			if err != nil || stamp.Before(cutoff) {
				continue
			}
			status, _ := strconv.Atoi(m[3])
			stat := counts[ip]
			if stat == nil {
				stat = &WebIP{IP: ip}
				counts[ip] = stat
				clientFacts[ip] = map[string]int{}
			}
			if len(m) > 4 && m[4] != "" {
				browser, device := ClientDetails(m[4])
				clientFacts[ip][browser+"\x00"+device]++
			}
			stat.Requests++
			result.TotalRequests++
			if status >= 400 && status < 500 {
				stat.Errors4xx++
				result.Errors4xx++
			}
			if status >= 500 {
				stat.Errors5xx++
				result.Errors5xx++
			}
		}
		if scanner.Err() != nil {
			*notices = append(*notices, "HTTP access log reading stopped early: a line was too large or the log could not be fully read.")
		}
		f.Close()
	}
	if !foundReadable {
		*notices = append(*notices, "HTTP request counts unavailable: access log files exist but are not readable by the LinuxLens user.")
		return result
	}
	if bytesRead >= 32<<20 {
		*notices = append(*notices, "HTTP request counts are limited to 32 MiB of recent access-log data per collection.")
	}
	result.Available = true
	for ip, stat := range counts {
		best, most := "", 0
		for fact, n := range clientFacts[ip] {
			if n > most {
				best, most = fact, n
			}
		}
		if best != "" {
			parts := strings.SplitN(best, "\x00", 2)
			stat.Browser, stat.Device = parts[0], parts[1]
		} else {
			stat.Browser, stat.Device = "Not in access log", "Not in access log"
		}
		result.ByIP = append(result.ByIP, *stat)
	}
	sort.Slice(result.ByIP, func(i, j int) bool { return result.ByIP[i].Requests > result.ByIP[j].Requests })
	if len(result.ByIP) > 50 {
		result.ByIP = result.ByIP[:50]
	}
	return result
}

func readAuthLogs() ([]string, error) {
	files, _ := filepath.Glob("/var/log/auth.log*")
	if len(files) == 0 {
		return nil, fmt.Errorf("no auth.log files found")
	}
	lines := []string{}
	readable := false
	remaining := int64(32 << 20)
	for _, path := range files {
		if remaining <= 0 {
			break
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		var reader io.Reader = f
		var gz *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			gz, err = gzip.NewReader(f)
			if err != nil {
				f.Close()
				continue
			}
			reader = gz
		}
		readable = true
		scanner := bufio.NewScanner(io.LimitReader(reader, remaining))
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			lines = append(lines, line)
			remaining -= int64(len(line))
		}
		if gz != nil {
			gz.Close()
		}
		f.Close()
	}
	if !readable {
		return nil, fmt.Errorf("auth.log files are not readable")
	}
	return lines, nil
}

func sshLineTime(line string, now time.Time) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", false
	}
	cutoff := now.Add(-24 * time.Hour)
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if stamp, err := time.Parse(layout, fields[0]); err == nil {
			return stamp.Local().Format("2006-01-02 15:04:05"), !stamp.Before(cutoff)
		}
	}
	if len(fields) >= 3 {
		value := strings.Join(fields[:3], " ")
		stamp, err := time.ParseInLocation("Jan 2 15:04:05 2006", fmt.Sprintf("%s %d", value, now.Year()), now.Location())
		if err == nil && stamp.After(now.Add(time.Hour)) {
			stamp = stamp.AddDate(-1, 0, 0)
		}
		if err == nil {
			return stamp.Format("2006-01-02 15:04:05"), !stamp.Before(cutoff)
		}
	}
	return fields[0], false
}

func ClientDetails(ua string) (browser, device string) {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "edg/"):
		browser = "Edge"
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera"):
		browser = "Opera"
	case strings.Contains(lower, "firefox/"):
		browser = "Firefox"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios/"):
		browser = "Chrome"
	case strings.Contains(lower, "safari/"):
		browser = "Safari"
	case strings.Contains(lower, "curl/"):
		browser = "curl"
	case strings.Contains(lower, "wget/"):
		browser = "wget"
	default:
		browser = "Other / unknown"
	}
	var osName string
	switch {
	case strings.Contains(lower, "android"):
		osName = "Android"
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") || strings.Contains(lower, "ios"):
		osName = "iOS"
	case strings.Contains(lower, "windows"):
		osName = "Windows"
	case strings.Contains(lower, "mac os") || strings.Contains(lower, "macintosh"):
		osName = "macOS"
	case strings.Contains(lower, "cros"):
		osName = "ChromeOS"
	case strings.Contains(lower, "linux"):
		osName = "Linux"
	default:
		osName = "Unknown OS"
	}
	switch {
	case strings.Contains(lower, "ipad") || strings.Contains(lower, "tablet"):
		device = "Tablet · " + osName
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "iphone") || strings.Contains(lower, "android"):
		device = "Mobile · " + osName
	default:
		device = "Desktop/other · " + osName
	}
	return browser, device
}
