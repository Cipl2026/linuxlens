package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Location sources are tried in this fixed order. The first one that returns
// a location is used; the rest are recorded as skipped, so an opt-in external
// lookup never runs when a local source already answered. A source that fails
// or does not apply never stops the next one from being tried.
//
//  1. administrator: LINUXLENS_LOCATION, set by whoever runs the server.
//  2. cloud:         the cloud provider's own instance metadata service.
//  3. geoclue:       GeoClue2 over the system D-Bus, if it is already running
//                    and its configuration allows LinuxLens.
//  4. ip:            IP geolocation, only when LINUXLENS_IP_GEOLOCATION names a
//                    service. Off by default.
//
// The system time zone is never used as a location; the dashboard shows it
// separately, labelled as a hint.

// Coordinate precision settings (LINUXLENS_LOCATION_PRECISION).
const (
	PrecisionHidden   = "hidden"   // never show coordinates
	PrecisionCoarse   = "coarse"   // at most 1 decimal place (about 11 km); default
	PrecisionAccuracy = "accuracy" // as precise as the reported accuracy, at most 3 decimals (about 110 m)
)

// IP geolocation services LinuxLens can use when an administrator opts in.
// The URL is fixed in code; it is never read from configuration.
var ipServices = map[string]string{
	"ipinfo": "https://ipinfo.io/json",
}

// locResult is what one source reports.
type locResult struct {
	status string // used, no-result, failed, disabled, not-applicable
	detail string
	loc    Location
}

// locationSource is one pluggable way of finding the server's location.
type locationSource struct {
	ID, Name string
	Locate   func(ctx context.Context) locResult
}

// resolveLocation tries sources in order and returns the first location found,
// with a record of what every source did.
func resolveLocation(ctx context.Context, sources []locationSource, provider string, now time.Time) (Location, Source) {
	var (
		found   *Location
		checked []LocationCheck
		failed  []string
	)
	for _, src := range sources {
		check := LocationCheck{ID: src.ID, Name: src.Name}
		if found != nil {
			check.Status, check.Detail = "skipped", "Not needed: an earlier source answered."
			checked = append(checked, check)
			continue
		}
		r := safeLocate(ctx, src)
		check.Status, check.Detail = r.status, r.detail
		if r.status == "used" {
			loc := r.loc
			found = &loc
		} else if r.status == "failed" {
			failed = append(failed, src.Name)
		}
		checked = append(checked, check)
	}
	short := map[string]string{"administrator": "administrator setting", "cloud": "cloud metadata", "geoclue": "GeoClue", "ip": "IP lookup"}
	names := make([]string, 0, len(checked))
	for _, c := range checked {
		names = append(names, firstNonEmpty(short[c.ID], c.Name))
	}
	if found == nil {
		loc := Location{Kind: "none", KindLabel: "Unknown", Provider: provider, CollectedAt: now, Checked: checked,
			Detail: "No source returned a location. LinuxLens does not guess, and the time zone is not a location."}
		src := ok("location resolver", now)
		src.Reason = "Location unknown. Checked: " + strings.Join(names, ", ") + "."
		if len(failed) > 0 {
			src.Status = StatusPartial
			src.Hint = "Failed: " + strings.Join(failed, ", ") + ". See Hardware & health for details."
		}
		return loc, src
	}
	found.Provider, found.CollectedAt, found.Checked = provider, now, checked
	src := ok(found.Source, now)
	if len(failed) > 0 {
		src.Reason = "Earlier sources failed (" + strings.Join(failed, ", ") + "), so a later source was used."
	}
	return *found, src
}

// safeLocate runs one source and turns a panic into a failure, so a broken
// source cannot stop the others.
func safeLocate(ctx context.Context, src locationSource) (r locResult) {
	defer func() {
		if p := recover(); p != nil {
			r = locResult{status: "failed", detail: fmt.Sprintf("internal error: %v", p)}
		}
	}()
	return src.Locate(ctx)
}

// cleanLocationText validates the administrator's location text: printable,
// at most 100 characters.
func cleanLocationText(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if len([]rune(v)) > 100 {
		return "", errors.New("longer than 100 characters")
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return "", errors.New("contains control characters")
		}
	}
	return v, nil
}

func adminSource(text string) locationSource {
	return locationSource{ID: "administrator", Name: "Administrator setting (LINUXLENS_LOCATION)", Locate: func(context.Context) locResult {
		if strings.TrimSpace(text) == "" {
			return locResult{status: "not-applicable", detail: "Not set."}
		}
		v, err := cleanLocationText(text)
		if err != nil {
			return locResult{status: "failed", detail: "Ignored: the value is " + err.Error() + "."}
		}
		return locResult{status: "used", detail: "Set by the administrator.", loc: Location{Kind: "administrator", KindLabel: "Administrator configured",
			Source: "LINUXLENS_LOCATION setting", Place: v, Detail: "Entered by whoever runs this server. LinuxLens does not verify it."}}
	}}
}

// decimalsFor returns how many decimal places of latitude/longitude the
// accuracy justifies (one degree of latitude is about 111 km).
func decimalsFor(accuracyM float64) int {
	if accuracyM <= 0 || math.IsNaN(accuracyM) || math.IsInf(accuracyM, 0) {
		return 0
	}
	d := int(math.Floor(math.Log10(111000 / accuracyM)))
	return max(0, min(3, d))
}

// roundCoords applies the precision setting. It returns nil pointers when
// coordinates should not be shown.
func roundCoords(lat, lon, accuracyM float64, precision string) (*float64, *float64, int) {
	if precision == PrecisionHidden || math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return nil, nil, 0
	}
	d := decimalsFor(accuracyM)
	if precision != PrecisionAccuracy {
		d = min(d, 1)
	}
	p := math.Pow10(d)
	rl, ro := math.Round(lat*p)/p, math.Round(lon*p)/p
	return &rl, &ro, d
}

// accuracyText formats an accuracy radius: "±850 m", "±3 km".
func accuracyText(m float64) string {
	switch {
	case m <= 0:
		return "accuracy not reported"
	case m < 1000:
		return fmt.Sprintf("±%.0f m", m)
	default:
		return fmt.Sprintf("±%.0f km", math.Round(m/1000))
	}
}

// ipLocator is the opt-in IP geolocation source. Results are cached for a day.
type ipLocator struct {
	service, url string
	http         *http.Client
	ttl          time.Duration

	mu      sync.Mutex
	last    locResult
	fetched time.Time
}

func newIPLocator(service string) *ipLocator {
	return &ipLocator{
		service: service, url: ipServices[service], ttl: 24 * time.Hour,
		http: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
				TLSHandshakeTimeout: 3 * time.Second,
				DisableKeepAlives:   true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

var placeText = regexp.MustCompile(`^[\p{L}\p{M}0-9 .,'()&-]{1,64}$`)

func (l *ipLocator) source() locationSource {
	name := "IP geolocation"
	if l.service != "" && l.service != "off" {
		name += " (" + l.service + ")"
	}
	return locationSource{ID: "ip", Name: name, Locate: l.locate}
}

func (l *ipLocator) locate(ctx context.Context) locResult {
	switch {
	case l.service == "" || l.service == "off":
		return locResult{status: "disabled", detail: "Off by default. An administrator can enable it with LINUXLENS_IP_GEOLOCATION; it sends this server's public IP to an outside service."}
	case l.url == "":
		return locResult{status: "failed", detail: fmt.Sprintf("Unknown service %q in LINUXLENS_IP_GEOLOCATION (supported: ipinfo).", l.service)}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.fetched.IsZero() && time.Since(l.fetched) < l.ttl {
		return l.last
	}
	l.last, l.fetched = l.fetch(ctx), time.Now()
	return l.last
}

func (l *ipLocator) fetch(ctx context.Context) locResult {
	host := strings.TrimPrefix(strings.SplitN(strings.TrimPrefix(l.url, "https://"), "/", 2)[0], "http://")
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url, nil)
	if err != nil {
		return locResult{status: "failed", detail: err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "LinuxLens")
	resp, err := l.http.Do(req)
	if err != nil {
		return locResult{status: "failed", detail: "Lookup at " + host + " failed: " + err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(body) > 4096 || resp.StatusCode != http.StatusOK {
		return locResult{status: "failed", detail: fmt.Sprintf("Lookup at %s returned an unusable response (HTTP %d).", host, resp.StatusCode)}
	}
	var r struct {
		City, Region, Country string
		Bogon                 bool
	}
	if json.Unmarshal(body, &r) != nil {
		return locResult{status: "failed", detail: "Lookup at " + host + " returned invalid JSON."}
	}
	var parts []string
	for _, p := range []string{r.City, r.Region, r.Country} {
		if p = strings.TrimSpace(p); p != "" && placeText.MatchString(p) {
			parts = append(parts, p)
		}
	}
	if r.Bogon || len(parts) == 0 {
		return locResult{status: "no-result", detail: host + " had no location for this server's public IP."}
	}
	country := ""
	if c := strings.TrimSpace(r.Country); len(c) == 2 && placeText.MatchString(c) {
		country = strings.ToUpper(c)
	}
	return locResult{status: "used", detail: "Estimated from the public IP.", loc: Location{
		Kind: "ip-estimate", KindLabel: "IP-based estimate (approximate)", Approximate: true, External: host,
		Source: host + " (sent this server's public IP)", Place: strings.Join(parts, ", "), Country: country,
		Detail: "Estimated from the public IP address by " + host + ". IP locations are often wrong by a city or more, and show the network owner's location for proxies, VPNs and some clouds.",
	}}
}
