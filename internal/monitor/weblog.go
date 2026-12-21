package monitor

import (
	"bufio"
	"compress/gzip"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Nginx/Apache "combined" (or "common") format:
// IP ident user [time] "request" status bytes ["referer" "user-agent"]
var accessLogLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (?:\d+|-)(?: "[^"]*" "([^"]*)")?`)

const (
	webReadBudget  = 32 << 20 // bytes read per update
	webMaxIPs      = 2000     // distinct IPs kept per minute bucket
	webMaxPaths    = 500      // distinct paths kept per minute bucket
	otherIPsLabel  = "(other addresses)"
	otherPathLabel = "(other paths)"
)

type accessRecord struct {
	IP     string
	When   time.Time
	Path   string
	Status int
	UA     string
	Probe  []string
}

func parseAccessLine(line string) (accessRecord, bool) {
	m := accessLogLine.FindStringSubmatch(line)
	if m == nil || net.ParseIP(m[1]) == nil {
		return accessRecord{}, false
	}
	when, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	if err != nil {
		return accessRecord{}, false
	}
	status, _ := strconv.Atoi(m[4])
	return accessRecord{IP: m[1], When: when, Path: requestPath(m[3]), Status: status, UA: m[5], Probe: probeSignals(m[3])}, true
}

func probeSignals(request string) []string {
	fields := strings.Fields(request)
	if len(fields) < 2 { return nil }
	target, err := url.QueryUnescape(fields[1]); if err != nil { target = fields[1] }
	low := strings.ToLower(target)
	signals := []string{}
	for _, p := range []string{"/.env", "/.git/", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/cgi-bin/"} {
		if strings.Contains(low, p) { signals = append(signals, "scanner path"); break }
	}
	if strings.Contains(low, "../") || strings.Contains(low, "%2e%2e") || strings.Contains(low, "%2f") && strings.Contains(low, "..") { signals = append(signals, "path traversal") }
	if strings.Contains(low, "union select") || strings.Contains(low, "' or ") || strings.Contains(low, "%27%20or") || strings.Contains(low, "sleep(") || strings.Contains(low, "information_schema") { signals = append(signals, "SQL injection pattern") }
	if strings.Contains(low, "<script") || strings.Contains(low, "%3cscript") || strings.Contains(low, "javascript:") || strings.Contains(low, "onerror=") { signals = append(signals, "XSS pattern") }
	return signals
}

// requestPath keeps only the path of the request line: no method, query string or protocol.
func requestPath(request string) string {
	parts := strings.Fields(request)
	if len(parts) < 2 || !strings.HasPrefix(parts[1], "/") {
		return "(not a page request)"
	}
	path := parts[1]
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if len(path) > 120 {
		path = path[:117] + "…"
	}
	return path
}

type webIPAgg struct {
	requests, e4, e5 int
	automated        bool
	clients          map[string]int
}

type webBucket struct {
	total, e4, e5, automated int
	ips                      map[string]*webIPAgg
	paths                    map[string]int
	probes                   map[string]*webProbeAgg
}

type webProbeAgg struct { requests, errors int; signals map[string]bool }

// webTracker reads access logs incrementally: it remembers how far it has
// read each file (by inode, so rotation is handled) and keeps per-minute
// counts for the last 24 hours.
type webTracker struct {
	globs       []string
	offsets     map[[2]uint64]int64
	buckets     map[int64]*webBucket
	initialized bool
	truncatedAt time.Time // last time data was skipped; the window is incomplete for 24 h after
	found       bool
	readable    bool
	sources     []string
	lastErr     string
}

func newWebTracker(globs []string) *webTracker {
	return &webTracker{globs: globs, offsets: map[[2]uint64]int64{}, buckets: map[int64]*webBucket{}}
}

// candidateFiles expands the globs. When a directory can be traversed but
// not listed (RHEL's /var/log/nginx is 0711), the literal file is tried too.
func (w *webTracker) candidateFiles() []string {
	seen := map[string]bool{}
	files := []string{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	for _, g := range w.globs {
		matches, _ := filepath.Glob(g)
		for _, m := range matches {
			add(m)
		}
		if literal := strings.TrimRight(g, "*"); literal != g && !strings.ContainsAny(literal, "*?[") {
			if _, err := os.Stat(literal); err == nil {
				add(literal)
			}
		}
	}
	return files
}

func (w *webTracker) update(now time.Time) {
	cutoff := now.Add(-24 * time.Hour)
	type candidate struct {
		path string
		info os.FileInfo
	}
	cands := []candidate{}
	for _, p := range w.candidateFiles() {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			cands = append(cands, candidate{p, info})
		}
	}
	w.found = len(cands) > 0
	// Newest first, so the read budget goes to recent data.
	sort.Slice(cands, func(i, j int) bool { return cands[i].info.ModTime().After(cands[j].info.ModTime()) })
	budget := int64(webReadBudget)
	seenIDs := map[[2]uint64]bool{}
	sources := []string{}
	readable := false
	truncated := false
	for _, c := range cands {
		gz := strings.HasSuffix(c.path, ".gz")
		dev, ino, hasID := fileID(c.info)
		id := [2]uint64{dev, ino}
		if hasID {
			seenIDs[id] = true
		}
		if c.info.ModTime().Before(cutoff) {
			if hasID && !gz {
				w.offsets[id] = c.info.Size()
			}
			continue
		}
		if gz && w.initialized {
			continue // compressed rotations are older than anything still being written
		}
		f, err := os.Open(c.path)
		if err != nil {
			w.lastErr = err.Error()
			continue
		}
		readable = true
		sources = append(sources, filepath.Base(c.path))
		if budget <= 0 {
			truncated = true
			f.Close()
			continue
		}
		if gz {
			if zr, err := gzip.NewReader(f); err == nil {
				n, cut := w.consume(zr, budget, cutoff, false)
				budget -= n
				truncated = truncated || cut
				zr.Close()
			}
			f.Close()
			continue
		}
		offset := int64(0)
		if hasID && w.initialized {
			offset = w.offsets[id]
		}
		size := c.info.Size()
		if offset > size { // truncated in place (copytruncate)
			offset = 0
		}
		skipPartial := false
		if size-offset > budget {
			offset = size - budget
			truncated, skipPartial = true, true
		}
		if _, err := f.Seek(offset, io.SeekStart); err == nil {
			n, cut := w.consume(f, budget, cutoff, skipPartial)
			truncated = truncated || cut
			budget -= n
			if hasID {
				w.offsets[id] = offset + n
			}
		}
		f.Close()
	}
	for id := range w.offsets {
		if !seenIDs[id] {
			delete(w.offsets, id)
		}
	}
	for minute := range w.buckets {
		if time.Unix(minute*60, 0).Before(cutoff) {
			delete(w.buckets, minute)
		}
	}
	w.sources, w.readable, w.initialized = sources, readable, true
	if truncated {
		w.truncatedAt = now
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// consume reads complete lines from r (at most budget bytes) and returns the
// bytes consumed and whether the budget ran out. A trailing line without a
// newline is left for the next update.
func (w *webTracker) consume(r io.Reader, budget int64, cutoff time.Time, skipFirst bool) (int64, bool) {
	counter := &countingReader{r: io.LimitReader(r, budget)}
	br := bufio.NewReaderSize(counter, 256*1024)
	var consumed int64
	first := skipFirst
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return consumed, counter.n >= budget
		}
		consumed += int64(len(line))
		if first {
			first = false
			continue
		}
		rec, ok := parseAccessLine(strings.TrimRight(line, "\r\n"))
		if !ok || rec.When.Before(cutoff) {
			continue
		}
		w.add(rec)
	}
}

func (w *webTracker) add(rec accessRecord) {
	minute := rec.When.Unix() / 60
	b := w.buckets[minute]
	if b == nil {
		b = &webBucket{ips: map[string]*webIPAgg{}, paths: map[string]int{}, probes: map[string]*webProbeAgg{}}
		w.buckets[minute] = b
	}
	automated := rec.UA != "" && IsAutomated(rec.UA) // empty: log format has no User-Agent field
	b.total++
	if automated {
		b.automated++
	}
	if rec.Status >= 400 && rec.Status < 500 {
		b.e4++
	} else if rec.Status >= 500 {
		b.e5++
	}
	ipKey := rec.IP
	if _, exists := b.ips[ipKey]; !exists && len(b.ips) >= webMaxIPs {
		ipKey = otherIPsLabel
	}
	agg := b.ips[ipKey]
	if agg == nil {
		agg = &webIPAgg{clients: map[string]int{}}
		b.ips[ipKey] = agg
	}
	agg.requests++
	if rec.Status >= 400 && rec.Status < 500 {
		agg.e4++
	} else if rec.Status >= 500 {
		agg.e5++
	}
	agg.automated = agg.automated || automated
	if rec.UA != "" && len(agg.clients) < 8 {
		browser, device := ClientDetails(rec.UA)
		agg.clients[browser+"\x00"+device]++
	}
	pathKey := rec.Path
	if _, exists := b.paths[pathKey]; !exists && len(b.paths) >= webMaxPaths {
		pathKey = otherPathLabel
	}
	b.paths[pathKey]++
	if len(rec.Probe) > 0 {
		p := b.probes[rec.IP]
		if p == nil { p = &webProbeAgg{signals: map[string]bool{}}; b.probes[rec.IP] = p }
		p.requests++
		if rec.Status >= 400 && rec.Status < 500 { p.errors++ }
		for _, signal := range rec.Probe { p.signals[signal] = true }
	}
}

func (w *webTracker) summary(now time.Time) (WebActivity, Source) {
	result := WebActivity{WindowHours: 24, ByIP: []WebIP{}, TopPaths: []PathCount{}, Sources: append([]string{}, w.sources...), Probing: []WebProbe{}}
	switch {
	case !w.found:
		return result, unavailable("access logs", "No Nginx or Apache access log was found in the configured locations.",
			"Set LINUXLENS_WEB_LOGS in /etc/linuxlens/linuxlens.env to your access log paths, then restart LinuxLens.", now)
	case !w.readable:
		return result, unavailable("access logs", "Access log files exist but the LinuxLens service cannot read them.",
			"On Debian/Ubuntu the logs are readable through the adm group. On RHEL-family systems see the README section on web logs.", now)
	}
	cutoff := now.Add(-24 * time.Hour)
	ips := map[string]*webIPAgg{}
	paths := map[string]int{}
	probes := map[string]*webProbeAgg{}
	for minute, b := range w.buckets {
		if time.Unix(minute*60, 0).Before(cutoff) {
			continue
		}
		result.TotalRequests += b.total
		result.Errors4xx += b.e4
		result.Errors5xx += b.e5
		result.Automated += b.automated
		for ip, a := range b.ips {
			t := ips[ip]
			if t == nil {
				t = &webIPAgg{clients: map[string]int{}}
				ips[ip] = t
			}
			t.requests += a.requests
			t.e4 += a.e4
			t.e5 += a.e5
			t.automated = t.automated || a.automated
			for k, v := range a.clients {
				t.clients[k] += v
			}
		}
		for p, n := range b.paths {
			paths[p] += n
		}
		for ip, v := range b.probes {
			t := probes[ip]
			if t == nil { t = &webProbeAgg{signals: map[string]bool{}}; probes[ip] = t }
			t.requests += v.requests; t.errors += v.errors
			for signal := range v.signals { t.signals[signal] = true }
		}
	}
	for ip, p := range probes {
		item := WebProbe{IP: ip, Requests: p.requests, ClientErrors: p.errors}
		for signal := range p.signals { item.Signals = append(item.Signals, signal) }
		sort.Strings(item.Signals); result.Probing = append(result.Probing, item)
	}
	sort.Slice(result.Probing, func(i, j int) bool { if result.Probing[i].Requests != result.Probing[j].Requests { return result.Probing[i].Requests > result.Probing[j].Requests }; return result.Probing[i].IP < result.Probing[j].IP })
	if len(result.Probing) > 50 { result.Probing = result.Probing[:50] }
	for ip, a := range ips {
		item := WebIP{IP: ip, Requests: a.requests, Errors4xx: a.e4, Errors5xx: a.e5, Automated: a.automated, Browser: "Not in access log", Device: "Not in access log"}
		best, most := "", 0
		for k, v := range a.clients {
			if v > most || (v == most && k < best) {
				best, most = k, v
			}
		}
		if best != "" {
			item.Browser, item.Device, _ = strings.Cut(best, "\x00")
		}
		result.ByIP = append(result.ByIP, item)
	}
	sort.Slice(result.ByIP, func(i, j int) bool {
		if result.ByIP[i].Requests != result.ByIP[j].Requests {
			return result.ByIP[i].Requests > result.ByIP[j].Requests
		}
		return result.ByIP[i].IP < result.ByIP[j].IP
	})
	if len(result.ByIP) > 50 {
		result.ByIP = result.ByIP[:50]
	}
	for p, n := range paths {
		result.TopPaths = append(result.TopPaths, PathCount{p, n})
	}
	sort.Slice(result.TopPaths, func(i, j int) bool {
		if result.TopPaths[i].Requests != result.TopPaths[j].Requests {
			return result.TopPaths[i].Requests > result.TopPaths[j].Requests
		}
		return result.TopPaths[i].Path < result.TopPaths[j].Path
	})
	if len(result.TopPaths) > 15 {
		result.TopPaths = result.TopPaths[:15]
	}
	result.Available = true
	result.Truncated = !w.truncatedAt.IsZero() && now.Sub(w.truncatedAt) < 24*time.Hour
	src := ok(strings.Join(result.Sources, ", "), now)
	if result.Truncated {
		src.Status = StatusPartial
		src.Reason = "Access logs are larger than LinuxLens reads at once (32 MiB), so the oldest part of the 24-hour window may be missing."
	}
	return result, src
}
