package monitor

import (
	"bufio"
	"compress/gzip"
	"context"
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
	Time   string `json:"time"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Result string `json:"result"`
	Method string `json:"method"`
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
var invalidSSH = regexp.MustCompile(`Invalid user ([^ ]+) from ([^ ]+)`)
var accessLogLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^]]+)\] "[^"]*" (\d{3})\b`)

func collectActivity(ctx context.Context) ActivityData {
	data := ActivityData{Notices: []string{}}
	data.SSH = collectSSH(ctx, &data.Notices)
	data.Web = collectWeb(&data.Notices)
	return data
}

func collectSSH(ctx context.Context, notices *[]string) SSHActivity {
	result := SSHActivity{WindowHours: 24, ByIP: []SSHIP{}, Recent: []SSHEvent{}}
	lines, err := command(ctx, "journalctl", "--since=24 hours ago", "--no-pager", "-o", "short-iso", "-n", "10000", "-u", "ssh.service")
	if err != nil {
		*notices = append(*notices, "SSH authentication history unavailable: journalctl could not read ssh.service logs. Check journal permissions or the SSH service unit name.")
		return result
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
			result.Successful++
		case failedSSH.MatchString(line):
			match = failedSSH.FindStringSubmatch(line)
			event.Result = "failed"
			event.Method = match[1]
			event.User = match[2]
			event.IP = match[3]
			result.Failed++
		case invalidSSH.MatchString(line):
			match = invalidSSH.FindStringSubmatch(line)
			event.Result = "failed"
			event.Method = "invalid user"
			event.User = match[1]
			event.IP = match[2]
			result.Failed++
		default:
			continue
		}
		if net.ParseIP(event.IP) == nil {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) > 0 {
			event.Time = parts[0]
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
	for _, stat := range counts {
		result.ByIP = append(result.ByIP, *stat)
	}
	sort.Slice(result.ByIP, func(i, j int) bool { return result.ByIP[i].Requests > result.ByIP[j].Requests })
	if len(result.ByIP) > 50 {
		result.ByIP = result.ByIP[:50]
	}
	return result
}
