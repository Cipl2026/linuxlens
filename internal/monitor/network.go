package monitor

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tcpEntry struct {
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	State      string
}

const (
	tcpEstablished = "01"
	tcpListen      = "0A"
)

// parseProcNetTCP parses /proc/net/tcp or /proc/net/tcp6 content.
func parseProcNetTCP(data string) []tcpEntry {
	out := []tcpEntry{}
	scanner := bufio.NewScanner(strings.NewReader(data))
	scanner.Scan() // header
	for scanner.Scan() {
		v := strings.Fields(scanner.Text())
		if len(v) < 4 {
			continue
		}
		lip, lport, ok1 := splitHexAddr(v[1])
		rip, rport, ok2 := splitHexAddr(v[2])
		if !ok1 || !ok2 {
			continue
		}
		out = append(out, tcpEntry{lip, lport, rip, rport, strings.ToUpper(v[3])})
	}
	return out
}

func splitHexAddr(s string) (net.IP, int, bool) {
	host, port, found := strings.Cut(s, ":")
	if !found {
		return nil, 0, false
	}
	ip := decodeIP(host)
	p, err := strconv.ParseUint(port, 16, 16)
	if ip == nil || err != nil {
		return nil, 0, false
	}
	return ip, int(p), true
}

// decodeIP converts the little-endian hex form used by /proc/net/tcp*.
func decodeIP(h string) net.IP {
	if len(h) != 8 && len(h) != 32 {
		return nil
	}
	b := make([]byte, len(h)/2)
	for i := range b {
		n, err := strconv.ParseUint(h[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil
		}
		b[i] = byte(n)
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	return net.IP(b)
}

type peerStats struct {
	connections         int
	inbound, outbound   int
	localPorts, remotes map[int]bool
	services            map[string]bool
}

// summarizeTCP builds listening ports and grouped peers. A connection is
// inbound when its local port is one the server listens on.
func summarizeTCP(entries []tcpEntry) (listening []ListenPort, peers []Peer, total int) {
	listenPorts := map[int]bool{}
	seenListen := map[string]bool{}
	listening = []ListenPort{}
	for _, e := range entries {
		if e.State != tcpListen {
			continue
		}
		listenPorts[e.LocalPort] = true
		addr := e.LocalIP.String()
		key := addr + "|" + strconv.Itoa(e.LocalPort)
		if seenListen[key] {
			continue
		}
		seenListen[key] = true
		exposure := "specific"
		switch {
		case e.LocalIP.IsUnspecified():
			exposure, addr = "all", "All interfaces"
		case e.LocalIP.IsLoopback():
			exposure = "local"
		}
		listening = append(listening, ListenPort{Port: e.LocalPort, Address: addr, Exposure: exposure, Service: tcpService(e.LocalPort)})
	}
	sort.Slice(listening, func(i, j int) bool {
		if listening[i].Port != listening[j].Port {
			return listening[i].Port < listening[j].Port
		}
		return listening[i].Address < listening[j].Address
	})
	// Collapse IPv4 + IPv6 "all interfaces" duplicates.
	dedup := listening[:0]
	for i, l := range listening {
		if i > 0 && l.Exposure == "all" && dedup[len(dedup)-1].Port == l.Port && dedup[len(dedup)-1].Exposure == "all" {
			continue
		}
		dedup = append(dedup, l)
	}
	listening = dedup

	stats := map[string]*peerStats{}
	for _, e := range entries {
		if e.State != tcpEstablished || e.RemoteIP.IsLoopback() || e.RemoteIP.IsUnspecified() {
			continue
		}
		ip := e.RemoteIP.String()
		st := stats[ip]
		if st == nil {
			st = &peerStats{localPorts: map[int]bool{}, remotes: map[int]bool{}, services: map[string]bool{}}
			stats[ip] = st
		}
		st.connections++
		st.localPorts[e.LocalPort] = true
		st.remotes[e.RemotePort] = true
		if listenPorts[e.LocalPort] {
			st.inbound++
			name := tcpService(e.LocalPort)
			if name == "" {
				name = "port " + strconv.Itoa(e.LocalPort)
			}
			st.services["Inbound: "+name] = true
		} else {
			st.outbound++
			name := tcpService(e.RemotePort)
			if name == "" {
				name = "port " + strconv.Itoa(e.RemotePort)
			}
			st.services["Outbound: "+name] = true
		}
	}
	peers = []Peer{}
	for ip, st := range stats {
		dir := "mixed"
		if st.outbound == 0 {
			dir = "inbound"
		} else if st.inbound == 0 {
			dir = "outbound"
		}
		peers = append(peers, Peer{IP: ip, Connections: st.connections, Direction: dir, LocalPorts: sortedPorts(st.localPorts), RemotePorts: sortedPorts(st.remotes), Services: sortedStrings(st.services)})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Connections != peers[j].Connections {
			return peers[i].Connections > peers[j].Connections
		}
		return peers[i].IP < peers[j].IP
	})
	total = len(peers)
	if len(peers) > 50 {
		peers = peers[:50]
	}
	return listening, peers, total
}

// netCounters are the /proc/net/dev fields LinuxLens uses.
type netCounters struct {
	rxBytes, rxPackets, rxErrs, rxDrop uint64
	txBytes, txPackets, txErrs, txDrop uint64
}

func parseNetDev(text string) map[string]netCounters {
	out := map[string]netCounters{}
	for _, line := range strings.Split(text, "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		f := strings.Fields(rest)
		if len(f) >= 12 {
			out[strings.TrimSpace(name)] = netCounters{number(f[0]), number(f[1]), number(f[2]), number(f[3]), number(f[8]), number(f[9]), number(f[10]), number(f[11])}
		}
	}
	return out
}

// linkInfo reads operstate and speed; VMs often report no speed.
func linkInfo(root, name string) (string, int) {
	dir := filepath.Join(root, "sys/class/net", name)
	state := read(filepath.Join(dir, "operstate"))
	if state == "" {
		state = "unknown"
	}
	speed := -1
	if v, err := strconv.Atoi(read(filepath.Join(dir, "speed"))); err == nil && v > 0 && v < 10000000 {
		speed = v
	}
	return state, speed
}

func (c *Collector) collectNetwork(ctx context.Context, s *Snapshot, force bool, now time.Time) {
	counters := parseNetDev(read("/proc/net/dev"))
	elapsed := now.Sub(c.netPrevTime).Seconds()
	names := make([]string, 0, len(counters))
	for name := range counters {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cur := counters[name]
		n := Network{Name: name, Received: cur.rxBytes, Sent: cur.txBytes, RxRate: -1, TxRate: -1,
			RxPackets: cur.rxPackets, TxPackets: cur.txPackets, RxErrors: cur.rxErrs, TxErrors: cur.txErrs, RxDropped: cur.rxDrop, TxDropped: cur.txDrop}
		n.State, n.SpeedMbps = linkInfo(c.root, name)
		if prev, ok := c.netPrev[name]; ok && elapsed > 0 && cur.rxBytes >= prev.rxBytes && cur.txBytes >= prev.txBytes {
			n.RxRate = float64(cur.rxBytes-prev.rxBytes) / elapsed
			n.TxRate = float64(cur.txBytes-prev.txBytes) / elapsed
		}
		s.Network = append(s.Network, n)
	}
	c.netPrev, c.netPrevTime = counters, now

	entries := []tcpEntry{}
	readable := 0
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		readable++
		entries = append(entries, parseProcNetTCP(string(data))...)
	}
	if readable == 0 {
		s.Sources["connections"] = unavailable("/proc/net/tcp", "TCP socket tables could not be read.", "Check that /proc/net is visible to the LinuxLens service.", now)
	} else {
		s.Listening, s.Peers, s.PeersTotal = summarizeTCP(entries)
		s.Sources["connections"] = ok("/proc/net/tcp, /proc/net/tcp6", now)
	}

	if !c.cfg.Probes {
		c.probes = Probes{DNS: StatusDisabled, Internet: StatusDisabled}
		s.Sources["probes"] = Source{Status: StatusDisabled, Source: "configuration", Reason: "Internet checks are turned off (LINUXLENS_PROBES=false).", CollectedAt: now}
	} else {
		if force || c.probesAt.IsZero() || now.Sub(c.probesAt) >= c.cfg.ProbeInterval {
			c.probes = runProbes(ctx, c.cfg.DNSProbeHost, c.cfg.TCPProbeAddr)
			c.probesAt = now
		}
		s.Sources["probes"] = Source{Status: StatusOK, Source: "DNS " + c.cfg.DNSProbeHost + ", TCP " + c.cfg.TCPProbeAddr, CollectedAt: c.probesAt}
	}
	s.Probes, s.DNS, s.Internet = c.probes, c.probes.DNS, c.probes.Internet
}

func runProbes(ctx context.Context, dnsHost, tcpAddr string) Probes {
	p := Probes{DNS: "unreachable", Internet: "unreachable", DNSTarget: dnsHost, TCPTarget: tcpAddr, CheckedAt: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := net.DefaultResolver.LookupHost(ctx, dnsHost); err == nil {
			p.DNS = "reachable"
		}
	}()
	go func() {
		defer wg.Done()
		var d net.Dialer
		if conn, err := d.DialContext(ctx, "tcp", tcpAddr); err == nil {
			p.Internet = "reachable"
			conn.Close()
		}
	}()
	wg.Wait()
	return p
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

var knownPorts = map[int]string{
	21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
	465: "SMTPS", 587: "SMTP submission", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 2375: "Docker API",
	2376: "Docker API (TLS)", 3000: "Web app (3000)", 3306: "MySQL/MariaDB", 5432: "PostgreSQL", 5672: "RabbitMQ",
	6379: "Redis", 8080: "HTTP (alt)", 8443: "HTTPS (alt)", 9070: "LinuxLens dashboard", 9090: "Prometheus",
	9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 41641: "Tailscale",
}

func tcpService(port int) string { return knownPorts[port] }
