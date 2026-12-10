package monitor

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Memory struct {
	Total     uint64 `json:"total"`
	Available uint64 `json:"available"`
	SwapTotal uint64 `json:"swapTotal"`
	SwapFree  uint64 `json:"swapFree"`
}
type Disk struct {
	Mount string `json:"mount"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}
type Process struct {
	PID  string `json:"pid"`
	Name string `json:"name"`
	RSS  uint64 `json:"rss"`
}
type Account struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	Shell string `json:"shell"`
}
type Session struct {
	User               string           `json:"user"`
	Terminal           string           `json:"terminal"`
	LoginTime          string           `json:"loginTime"`
	Idle               string           `json:"idle"`
	PID                string           `json:"pid"`
	Source             string           `json:"source"`
	Raw                string           `json:"raw"`
	ProcessesAvailable bool             `json:"processesAvailable"`
	Processes          []SessionProcess `json:"processes"`
}
type SessionProcess struct {
	PID     string `json:"pid"`
	User    string `json:"user"`
	State   string `json:"state"`
	Elapsed string `json:"elapsed"`
	Command string `json:"command"`
}
type Peer struct {
	IP          string   `json:"ip"`
	Connections int      `json:"connections"`
	LocalPorts  []int    `json:"localPorts"`
	RemotePorts []int    `json:"remotePorts"`
	Services    []string `json:"services"`
}
type Network struct {
	Name     string `json:"name"`
	Received uint64 `json:"received"`
	Sent     uint64 `json:"sent"`
}
type ServiceFailure struct {
	Name     string `json:"name"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}
type Snapshot struct {
	Time            time.Time        `json:"time"`
	Host            string           `json:"host"`
	OS              string           `json:"os"`
	Kernel          string           `json:"kernel"`
	Uptime          float64          `json:"uptime"`
	CPUs            int              `json:"cpus"`
	CPU             float64          `json:"cpu"`
	Load            string           `json:"load"`
	Memory          Memory           `json:"memory"`
	Disks           []Disk           `json:"disks"`
	Processes       []Process        `json:"processes"`
	Accounts        []Account        `json:"accounts"`
	Sessions        []Session        `json:"sessions"`
	Peers           []Peer           `json:"peers"`
	Network         []Network        `json:"network"`
	FailedServices  []string         `json:"failedServices"`
	ServiceFailures []ServiceFailure `json:"serviceFailures"`
	SSH             SSHActivity      `json:"ssh"`
	Web             WebActivity      `json:"web"`
	DNS             string           `json:"dns"`
	Internet        string           `json:"internet"`
	Notices         []string         `json:"notices"`
}
type Collector struct {
	mu          sync.Mutex
	total, idle uint64
	activityAt  time.Time
	activity    ActivityData
}

func read(path string) string { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func number(s string) uint64  { n, _ := strconv.ParseUint(s, 10, 64); return n }
func command(ctx context.Context, name string, args ...string) ([]string, error) {
	b, e := exec.CommandContext(ctx, name, args...).Output()
	if e != nil {
		return nil, e
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return []string{}, nil
	}
	return strings.Split(s, "\n"), nil
}

var sessionSource = regexp.MustCompile(`\(([^)]+)\)\s*$`)
var safeTerminal = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

func collectSessions(ctx context.Context, lines []string) []Session {
	sessions := make([]Session, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		session := Session{
			User:      fields[0],
			Terminal:  fields[1],
			LoginTime: fields[2] + " " + fields[3],
			Idle:      fields[4],
			PID:       fields[5],
			Raw:       strings.TrimSpace(line),
			Processes: []SessionProcess{},
		}
		if match := sessionSource.FindStringSubmatch(line); len(match) == 2 {
			session.Source = match[1]
		}
		if safeTerminal.MatchString(session.Terminal) {
			rows, err := command(ctx, "ps", "-t", session.Terminal, "-o", "pid=,user=,stat=,etime=,comm=")
			if err == nil {
				session.ProcessesAvailable = true
				for _, row := range rows {
					parts := strings.Fields(row)
					if len(parts) < 5 {
						continue
					}
					session.Processes = append(session.Processes, SessionProcess{
						PID: parts[0], User: parts[1], State: parts[2], Elapsed: parts[3], Command: strings.Join(parts[4:], " "),
					})
				}
			}
		}
		sessions = append(sessions, session)
	}
	return sessions
}

func (c *Collector) Collect(ctx context.Context, forceActivity bool) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Snapshot{Time: time.Now(), CPUs: runtime.NumCPU(), CPU: -1, Disks: []Disk{}, Processes: []Process{}, Accounts: []Account{}, Sessions: []Session{}, Peers: []Peer{}, Network: []Network{}, FailedServices: []string{}, ServiceFailures: []ServiceFailure{}, Notices: []string{}}
	s.Host, _ = os.Hostname()
	s.Kernel = read("/proc/sys/kernel/osrelease")
	for _, line := range strings.Split(read("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			s.OS = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	if runtime.GOOS != "linux" {
		s.OS = runtime.GOOS
		s.Notices = append(s.Notices, "Linux collectors unavailable on this operating system.")
		return s
	}
	f := strings.Fields(read("/proc/uptime"))
	if len(f) > 0 {
		s.Uptime, _ = strconv.ParseFloat(f[0], 64)
	}
	s.Load = read("/proc/loadavg")
	stat := strings.Split(read("/proc/stat"), "\n")
	if len(stat) > 0 {
		v := strings.Fields(stat[0])
		var total, idle uint64
		for i := 1; i < len(v) && i <= 8; i++ {
			total += number(v[i])
		}
		if len(v) > 5 {
			idle = number(v[4]) + number(v[5])
		}
		if c.total > 0 && total > c.total {
			s.CPU = 100 * (1 - float64(idle-c.idle)/float64(total-c.total))
		}
		c.total = total
		c.idle = idle
	}
	mem := map[string]uint64{}
	for _, line := range strings.Split(read("/proc/meminfo"), "\n") {
		v := strings.Fields(line)
		if len(v) > 1 {
			mem[strings.TrimSuffix(v[0], ":")] = number(v[1]) * 1024
		}
	}
	s.Memory = Memory{mem["MemTotal"], mem["MemAvailable"], mem["SwapTotal"], mem["SwapFree"]}
	mounts := map[string]bool{}
	for _, line := range strings.Split(read("/proc/mounts"), "\n") {
		v := strings.Fields(line)
		if len(v) < 3 {
			continue
		}
		if !strings.HasPrefix(v[0], "/dev/") && v[1] != "/" {
			continue
		}
		mount := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`).Replace(v[1])
		if mounts[mount] {
			continue
		}
		mounts[mount] = true
		if d, ok := diskUsage(mount); ok {
			s.Disks = append(s.Disks, d)
		}
	}
	for _, line := range strings.Split(read("/etc/passwd"), "\n") {
		v := strings.Split(line, ":")
		if len(v) == 7 && !strings.HasSuffix(v[6], "nologin") && !strings.HasSuffix(v[6], "false") && v[6] != "" {
			s.Accounts = append(s.Accounts, Account{v[0], v[2], v[6]})
		}
	}
	sessionLines, err := command(ctx, "who", "-u")
	if err != nil {
		s.Notices = append(s.Notices, "Login sessions unavailable: who could not run.")
	} else {
		s.Sessions = collectSessions(ctx, sessionLines)
	}
	services, e := command(ctx, "systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
	if e != nil {
		s.Notices = append(s.Notices, "Failed services unavailable: systemd access required.")
	} else {
		s.FailedServices = services
		for _, service := range services {
			s.ServiceFailures = append(s.ServiceFailures, classifyService(service))
		}
	}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		if _, e := strconv.Atoi(entry.Name()); e != nil {
			continue
		}
		status := read("/proc/" + entry.Name() + "/status")
		p := Process{PID: entry.Name()}
		for _, line := range strings.Split(status, "\n") {
			v := strings.Fields(line)
			if len(v) > 1 {
				if v[0] == "Name:" {
					p.Name = strings.Join(v[1:], " ")
				}
				if v[0] == "VmRSS:" {
					p.RSS = number(v[1]) * 1024
				}
			}
		}
		if p.Name != "" {
			s.Processes = append(s.Processes, p)
		}
	}
	sort.Slice(s.Processes, func(i, j int) bool { return s.Processes[i].RSS > s.Processes[j].RSS })
	if len(s.Processes) > 12 {
		s.Processes = s.Processes[:12]
	}
	for _, line := range strings.Split(read("/proc/net/dev"), "\n") {
		v := strings.SplitN(line, ":", 2)
		if len(v) != 2 {
			continue
		}
		f := strings.Fields(v[1])
		if len(f) >= 9 {
			s.Network = append(s.Network, Network{strings.TrimSpace(v[0]), number(f[0]), number(f[8])})
		}
	}
	type peerStats struct {
		connections int
		localPorts  map[int]bool
		remotePorts map[int]bool
		services    map[string]bool
	}
	peers := map[string]*peerStats{}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, e := os.ReadFile(file)
		if e != nil {
			s.Notices = append(s.Notices, "Connection data unavailable: "+file)
			continue
		}
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		scanner.Scan()
		for scanner.Scan() {
			v := strings.Fields(scanner.Text())
			if len(v) < 4 || v[3] != "01" {
				continue
			}
			localParts := strings.Split(v[1], ":")
			remoteParts := strings.Split(v[2], ":")
			if len(localParts) != 2 || len(remoteParts) != 2 {
				continue
			}
			ip := decodeIP(remoteParts[0])
			if ip != "" {
				localPort, _ := strconv.ParseUint(localParts[1], 16, 16)
				remotePort, _ := strconv.ParseUint(remoteParts[1], 16, 16)
				stats := peers[ip]
				if stats == nil {
					stats = &peerStats{localPorts: map[int]bool{}, remotePorts: map[int]bool{}, services: map[string]bool{}}
					peers[ip] = stats
				}
				stats.connections++
				stats.localPorts[int(localPort)] = true
				stats.remotePorts[int(remotePort)] = true
				if service := tcpService(int(localPort)); service != "" {
					stats.services["Inbound: "+service] = true
				} else if service := tcpService(int(remotePort)); service != "" {
					stats.services["Outbound: "+service] = true
				} else {
					stats.services["Other TCP"] = true
				}
			}
		}
	}
	for ip, stats := range peers {
		s.Peers = append(s.Peers, Peer{IP: ip, Connections: stats.connections, LocalPorts: sortedPorts(stats.localPorts), RemotePorts: sortedPorts(stats.remotePorts), Services: sortedStrings(stats.services)})
	}
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].Connections > s.Peers[j].Connections })
	if len(s.Peers) > 30 {
		s.Peers = s.Peers[:30]
	}
	s.DNS = "unreachable"
	if _, e := net.DefaultResolver.LookupHost(ctx, "example.com"); e == nil {
		s.DNS = "reachable"
	}
	s.Internet = "unreachable"
	d := net.Dialer{Timeout: 2 * time.Second}
	if conn, e := d.DialContext(ctx, "tcp", "1.1.1.1:443"); e == nil {
		s.Internet = "reachable"
		conn.Close()
	}
	if forceActivity || c.activityAt.IsZero() || time.Since(c.activityAt) >= time.Minute {
		c.activity = collectActivity(ctx)
		c.activityAt = time.Now()
	}
	s.SSH = c.activity.SSH
	s.Web = c.activity.Web
	s.Notices = append(s.Notices, c.activity.Notices...)
	s.Notices = append(s.Notices, "IP counts are current established TCP connections, including inbound and outbound traffic; they are not website visits. Browser/device details are available only when web access logs include a User-Agent.", "Login-capable accounts are derived from /etc/passwd; directory-service accounts and SSH-only session classification are not included.")
	return s
}

func sortedPorts(ports map[int]bool) []int {
	result := make([]int, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Ints(result)
	return result
}

func sortedStrings(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func tcpService(port int) string {
	switch port {
	case 22:
		return "SSH"
	case 53:
		return "DNS"
	case 80:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 3306:
		return "MySQL"
	case 5432:
		return "PostgreSQL"
	case 6379:
		return "Redis"
	case 9070:
		return "LinuxLens dashboard"
	case 27017:
		return "MongoDB"
	default:
		return ""
	}
}

func classifyService(line string) ServiceFailure {
	fields := strings.Fields(line)
	name := line
	if len(fields) > 0 {
		name = fields[0]
	}
	severity := "warning"
	lower := strings.ToLower(name)
	if strings.Contains(lower, "fwupd") || strings.Contains(lower, "update-motd") {
		severity = "info"
	}
	for _, critical := range []string{"ssh.service", "sshd.service", "systemd-logind.service", "systemd-networkd.service", "networking.service", "NetworkManager.service"} {
		if strings.EqualFold(name, critical) {
			severity = "critical"
		}
	}
	return ServiceFailure{Name: name, Detail: line, Severity: severity}
}
func decodeIP(h string) string {
	if len(h) != 8 && len(h) != 32 {
		return ""
	}
	b := make([]byte, len(h)/2)
	for i := 0; i < len(b); i++ {
		n, e := strconv.ParseUint(h[i*2:i*2+2], 16, 8)
		if e != nil {
			return ""
		}
		b[i] = byte(n)
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	return net.IP(b).String()
}
