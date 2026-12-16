// Package monitor collects read-only readings about the Linux server it runs on.
package monitor

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultWebLogGlobs are the access-log locations checked when none are configured.
var DefaultWebLogGlobs = []string{
	"/var/log/nginx/access.log*",
	"/var/log/nginx/*access*.log*",
	"/var/log/apache2/access.log*",
	"/var/log/apache2/*access*.log*",
	"/var/log/httpd/access_log*",
	"/var/log/httpd/*access*log*",
}

// Config controls optional collectors.
type Config struct {
	Version          string
	WebLogGlobs      []string
	Probes           bool
	DNSProbeHost     string
	TCPProbeAddr     string
	ProbeInterval    time.Duration
	ActivityInterval time.Duration
}

func (c Config) withDefaults() Config {
	if len(c.WebLogGlobs) == 0 {
		c.WebLogGlobs = DefaultWebLogGlobs
	}
	if c.DNSProbeHost == "" {
		c.DNSProbeHost = "example.com"
	}
	if c.TCPProbeAddr == "" {
		c.TCPProbeAddr = "1.1.1.1:443"
	}
	if c.ProbeInterval <= 0 {
		c.ProbeInterval = time.Minute
	}
	if c.ActivityInterval <= 0 {
		c.ActivityInterval = time.Minute
	}
	return c
}

// Collector keeps the state needed between samples (CPU counters, interface
// counters, log offsets) and produces Snapshots.
type Collector struct {
	mu  sync.Mutex
	cfg Config

	cpuTotal, cpuIdle uint64

	netPrev     map[string][2]uint64
	netPrevTime time.Time

	probes   Probes
	probesAt time.Time

	ssh       SSHActivity
	sshSource Source
	sshAt     time.Time

	web   *webTracker
	webAt time.Time
}

// NewCollector returns a Collector using cfg (zero values get defaults).
func NewCollector(cfg Config) *Collector {
	cfg = cfg.withDefaults()
	return &Collector{cfg: cfg, web: newWebTracker(cfg.WebLogGlobs)}
}

func read(path string) string { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func number(s string) uint64  { n, _ := strconv.ParseUint(s, 10, 64); return n }

// command runs a program with the C locale so output formats are predictable.
func command(ctx context.Context, name string, args ...string) ([]string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=")
	b, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return []string{}, nil
	}
	return strings.Split(s, "\n"), nil
}

func ok(source string, at time.Time) Source {
	return Source{Status: StatusOK, Source: source, CollectedAt: at}
}
func unavailable(source, reason, hint string, at time.Time) Source {
	return Source{Status: StatusUnavailable, Source: source, Reason: reason, Hint: hint, CollectedAt: at}
}

// Collect takes one sample. force re-reads logs and re-runs probes immediately.
func (c *Collector) Collect(ctx context.Context, force bool) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	zone, offset := now.Zone()
	s := Snapshot{
		Time: now, Version: c.cfg.Version, TimeZone: formatZone(zone, offset), CPUs: runtime.NumCPU(), CPU: -1,
		Disks: []Disk{}, Processes: []Process{}, ProcessGroups: []ProcessGroup{}, Accounts: []Account{},
		Sessions: []Session{}, Peers: []Peer{}, Listening: []ListenPort{}, Network: []Network{},
		ServiceFailures: []ServiceFailure{}, Sources: map[string]Source{}, Notices: []string{},
		SSH: SSHActivity{ByIP: []SSHIP{}, Recent: []SSHEvent{}}, Web: WebActivity{ByIP: []WebIP{}, TopPaths: []PathCount{}, Sources: []string{}},
	}
	s.Host, _ = os.Hostname()
	s.Kernel = read("/proc/sys/kernel/osrelease")
	for _, line := range strings.Split(read("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			s.OS = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	if runtime.GOOS != "linux" {
		s.OS = runtime.GOOS
		s.Notices = append(s.Notices, "Linux collectors are unavailable on this operating system.")
		return s
	}

	c.collectSystem(&s)
	users := readAccounts(&s)
	procs := scanProcesses(users)
	summarizeProcesses(&s, procs)
	s.Sources["system"] = ok("/proc", now)

	collectDisks(&s)
	if len(s.Disks) == 0 {
		s.Sources["disks"] = unavailable("/proc/mounts", "No filesystem statistics could be read.", "Check that /proc is mounted and readable.", now)
	} else {
		s.Sources["disks"] = ok("/proc/mounts + statfs", now)
	}

	s.Sessions, s.Sources["sessions"] = collectSessions(ctx, procs, s.Uptime, now)
	s.ServiceFailures, s.Sources["services"] = collectServices(ctx, now)

	c.collectNetwork(ctx, &s, force, now)

	if force || c.sshAt.IsZero() || now.Sub(c.sshAt) >= c.cfg.ActivityInterval {
		c.ssh, c.sshSource = collectSSH(ctx, now)
		c.sshAt = now
	}
	s.SSH, s.Sources["ssh"] = c.ssh, c.sshSource

	if force || c.webAt.IsZero() || now.Sub(c.webAt) >= c.cfg.ActivityInterval {
		c.web.update(now)
		c.webAt = now
	}
	s.Web, s.Sources["web"] = c.web.summary(now)

	for key, src := range s.Sources {
		if src.Status == StatusUnavailable || src.Status == StatusPartial {
			s.Notices = append(s.Notices, sourceLabel(key)+": "+src.Reason)
		}
	}
	sort.Strings(s.Notices)
	return s
}

func formatZone(name string, offset int) string {
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	return name + " (UTC" + sign + pad2(offset/3600) + ":" + pad2(offset%3600/60) + ")"
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func sourceLabel(key string) string {
	switch key {
	case "ssh":
		return "SSH history"
	case "web":
		return "Website requests"
	case "sessions":
		return "Login sessions"
	case "services":
		return "Failed services"
	case "connections":
		return "TCP connections"
	case "probes":
		return "Internet checks"
	case "disks":
		return "Storage"
	}
	return key
}

func (c *Collector) collectSystem(s *Snapshot) {
	if f := strings.Fields(read("/proc/uptime")); len(f) > 0 {
		s.Uptime, _ = strconv.ParseFloat(f[0], 64)
	}
	s.Load = read("/proc/loadavg")
	if lines := strings.SplitN(read("/proc/stat"), "\n", 2); len(lines) > 0 {
		v := strings.Fields(lines[0])
		var total, idle uint64
		for i := 1; i < len(v) && i <= 8; i++ { // user..steal; guest is already counted in user
			total += number(v[i])
		}
		if len(v) > 5 {
			idle = number(v[4]) + number(v[5])
		}
		if c.cpuTotal > 0 && total > c.cpuTotal && idle >= c.cpuIdle {
			s.CPU = 100 * (1 - float64(idle-c.cpuIdle)/float64(total-c.cpuTotal))
		}
		c.cpuTotal, c.cpuIdle = total, idle
	}
	s.Memory = parseMeminfo(read("/proc/meminfo"))
}

func parseMeminfo(text string) Memory {
	mem := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		v := strings.Fields(line)
		if len(v) > 1 {
			mem[strings.TrimSuffix(v[0], ":")] = number(v[1]) * 1024
		}
	}
	available, has := mem["MemAvailable"]
	if !has { // kernels before 3.14
		available = mem["MemFree"] + mem["Buffers"] + mem["Cached"]
	}
	return Memory{mem["MemTotal"], available, mem["SwapTotal"], mem["SwapFree"]}
}

// readAccounts fills login-capable accounts and returns a uid -> name map.
func readAccounts(s *Snapshot) map[string]string {
	users := map[string]string{}
	for _, line := range strings.Split(read("/etc/passwd"), "\n") {
		v := strings.Split(line, ":")
		if len(v) != 7 {
			continue
		}
		users[v[2]] = v[0]
		if v[6] != "" && !strings.HasSuffix(v[6], "nologin") && !strings.HasSuffix(v[6], "false") && !strings.HasSuffix(v[6], "sync") {
			s.Accounts = append(s.Accounts, Account{v[0], v[2], v[6]})
		}
	}
	return users
}

var pseudoFS = map[string]bool{"squashfs": true, "iso9660": true, "udf": true, "overlay": true, "tmpfs": true, "devtmpfs": true, "fuse.snapfuse": true}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// diskCandidates picks real filesystems from /proc/mounts text: block devices
// and ZFS, without snap loop images, read-only media or duplicate mounts of
// the same device (btrfs subvolumes, bind mounts).
func diskCandidates(mounts string) [][3]string {
	out := [][3]string{}
	seenMount := map[string]bool{}
	seenDevice := map[string]bool{}
	for _, line := range strings.Split(mounts, "\n") {
		v := strings.Fields(line)
		if len(v) < 4 {
			continue
		}
		device, mount, fstype, opts := v[0], unescapeMount(v[1]), v[2], v[3]
		isRoot := mount == "/"
		if !isRoot {
			if !strings.HasPrefix(device, "/dev/") && fstype != "zfs" {
				continue
			}
			if strings.HasPrefix(device, "/dev/loop") || pseudoFS[fstype] {
				continue
			}
			if opts == "ro" || strings.HasPrefix(opts, "ro,") {
				continue
			}
		}
		if seenMount[mount] || (!isRoot && seenDevice[device]) {
			continue
		}
		seenMount[mount], seenDevice[device] = true, true
		out = append(out, [3]string{device, mount, fstype})
	}
	return out
}

func collectDisks(s *Snapshot) {
	for _, c := range diskCandidates(read("/proc/mounts")) {
		if d, ok := diskUsage(c[1]); ok {
			d.Device, d.FSType = c[0], c[2]
			s.Disks = append(s.Disks, d)
		}
	}
}

func collectServices(ctx context.Context, now time.Time) ([]ServiceFailure, Source) {
	lines, err := command(ctx, "systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		return []ServiceFailure{}, unavailable("systemctl", "systemctl could not list failed units.", "LinuxLens needs systemd and access to the system D-Bus socket.", now)
	}
	out := []ServiceFailure{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, classifyService(line))
	}
	return out, ok("systemctl --failed", now)
}

var criticalUnits = []string{"ssh.service", "sshd.service", "systemd-logind.service", "systemd-networkd.service", "systemd-resolved.service", "networking.service", "NetworkManager.service", "dbus.service", "cron.service", "crond.service"}

func classifyService(line string) ServiceFailure {
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "●"))
	name := strings.TrimSpace(line)
	if len(fields) > 0 {
		name = fields[0]
	}
	severity := "warning"
	lower := strings.ToLower(name)
	if strings.Contains(lower, "fwupd") || strings.Contains(lower, "update-motd") || strings.Contains(lower, "apt-daily") || strings.Contains(lower, "snapd.seeded") {
		severity = "info"
	}
	for _, critical := range criticalUnits {
		if strings.EqualFold(name, critical) {
			severity = "critical"
		}
	}
	return ServiceFailure{Name: name, Detail: strings.TrimSpace(line), Severity: severity}
}
