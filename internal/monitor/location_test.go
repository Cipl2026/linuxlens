package monitor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func staticSource(id string, r locResult, calls *int) locationSource {
	return locationSource{ID: id, Name: id, Locate: func(context.Context) locResult {
		if calls != nil {
			*calls++
		}
		return r
	}}
}

func TestResolverOrderAndIndependence(t *testing.T) {
	later := 0
	sources := []locationSource{
		staticSource("a", locResult{status: "failed", detail: "boom"}, nil),
		{ID: "b", Name: "b", Locate: func(context.Context) locResult { panic("broken source") }},
		staticSource("c", locResult{status: "used", loc: Location{Kind: "cloud-region", KindLabel: "Cloud region", Region: "eu-west-1", Source: "c"}}, nil),
		staticSource("d", locResult{status: "used", loc: Location{Region: "never"}}, &later),
	}
	loc, src := resolveLocation(context.Background(), sources, "AWS", now)
	if loc.Region != "eu-west-1" || loc.Provider != "AWS" || src.Status != StatusOK || !strings.Contains(src.Reason, "a, b") {
		t.Fatalf("got %+v %+v", loc, src)
	}
	if later != 0 {
		t.Fatal("a source after the answer was still called")
	}
	got := []string{}
	for _, c := range loc.Checked {
		got = append(got, c.ID+"="+c.Status)
	}
	if strings.Join(got, ",") != "a=failed,b=failed,c=used,d=skipped" {
		t.Fatalf("checked = %v", got)
	}
}

func TestResolverUnknownListsSources(t *testing.T) {
	loc, src := resolveLocation(context.Background(), []locationSource{
		staticSource("Cloud", locResult{status: "not-applicable"}, nil),
		staticSource("GeoClue", locResult{status: "no-result"}, nil),
	}, "", now)
	if loc.Kind != "none" || loc.KindLabel != "Unknown" || loc.Region != "" || loc.Place != "" || loc.Latitude != nil {
		t.Fatalf("unknown location must carry no values: %+v", loc)
	}
	if src.Status != StatusOK || !strings.Contains(src.Reason, "Checked: Cloud, GeoClue") {
		t.Fatalf("source: %+v", src)
	}
	_, src = resolveLocation(context.Background(), []locationSource{staticSource("Cloud", locResult{status: "failed"}, nil)}, "", now)
	if src.Status != StatusPartial {
		t.Fatalf("a failed source with no answer should be partial: %+v", src)
	}
}

func TestAdminSource(t *testing.T) {
	r := adminSource("  Frankfurt, rack 12 ").Locate(context.Background())
	if r.status != "used" || r.loc.Place != "Frankfurt, rack 12" || r.loc.KindLabel != "Administrator configured" || r.loc.Approximate {
		t.Fatalf("valid: %+v", r)
	}
	if r := adminSource("").Locate(context.Background()); r.status != "not-applicable" {
		t.Fatalf("empty: %+v", r)
	}
	for _, bad := range []string{strings.Repeat("x", 101), "Mumbai\x1b[31m"} {
		if r := adminSource(bad).Locate(context.Background()); r.status != "failed" {
			t.Errorf("%q accepted: %+v", bad, r)
		}
	}
}

func TestCloudLocate(t *testing.T) {
	do := dmiInfo{SysVendor: "DigitalOcean", ProductName: "Droplet"}
	calls := 0
	c := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { calls++; w.Write([]byte("blr1")) })
	if r := cloudLocate(context.Background(), do, true, c); r.status != "used" || r.loc.Region != "blr1" || r.loc.KindLabel != "Cloud region" {
		t.Errorf("metadata: %+v", r)
	}
	calls = 0
	if r := cloudLocate(context.Background(), do, false, c); r.status != "disabled" || calls != 0 {
		t.Errorf("disabled: %+v calls=%d", r, calls)
	}
	down := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	if r := cloudLocate(context.Background(), do, true, down); r.status != "failed" || r.loc.Region != "" {
		t.Errorf("down: %+v", r)
	}
	calls = 0
	if r := cloudLocate(context.Background(), dmiInfo{SysVendor: "Dell Inc."}, true, c); r.status != "not-applicable" || calls != 0 {
		t.Errorf("bare metal: %+v calls=%d", r, calls)
	}
	if r := cloudLocate(context.Background(), dmiInfo{}, true, c); r.status != "not-applicable" || !strings.Contains(r.detail, "DMI") {
		t.Errorf("no DMI: %+v", r)
	}
}

func TestMetadataMoreProviders(t *testing.T) {
	linode := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/v1/token" && r.Header.Get("Metadata-Token-Expiry-Seconds") != "":
			w.Write([]byte("tok123"))
		case r.URL.Path == "/v1/instance" && r.Header.Get("Metadata-Token") == "tok123":
			w.Write([]byte("id: 1\nlabel: web\nregion: us-iad\ntype: g6-standard-1\n"))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	if region, _, err := linode.region(context.Background(), providerLinode); err != nil || region != "us-iad" {
		t.Errorf("linode: %q %v", region, err)
	}
	vultr := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/region/regioncode" {
			w.Write([]byte("EWR"))
		}
	})
	if region, _, err := vultr.region(context.Background(), providerVultr); err != nil || region != "EWR" {
		t.Errorf("vultr: %q %v", region, err)
	}
	ali := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" && r.Header.Get("X-aliyun-ecs-metadata-token-ttl-seconds") != "":
			w.Write([]byte("ALI"))
		case r.Header.Get("X-aliyun-ecs-metadata-token") != "ALI":
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/latest/meta-data/region-id":
			w.Write([]byte("cn-hangzhou"))
		case r.URL.Path == "/latest/meta-data/zone-id":
			w.Write([]byte("cn-hangzhou-i"))
		}
	})
	ali.alibabaBase, ali.base = ali.base, "http://192.0.2.1" // Alibaba must use its own fixed address
	if region, zone, err := ali.region(context.Background(), providerAlibaba); err != nil || region != "cn-hangzhou" || zone != "cn-hangzhou-i" {
		t.Errorf("alibaba: %q %q %v", region, zone, err)
	}
	os := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"uuid":"x","availability_zone":"nova","public_keys":{}}`))
	})
	if region, zone, err := os.region(context.Background(), providerOpenStack); err != nil || region != "" || zone != "nova" {
		t.Errorf("openstack: %q %q %v", region, zone, err)
	}
	big := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("a", 2000))) })
	if _, _, err := big.region(context.Background(), providerVultr); err == nil {
		t.Error("oversized response accepted")
	}
}

func TestRoundCoords(t *testing.T) {
	cases := []struct {
		acc       float64
		precision string
		wantDec   int
		wantLat   float64
	}{
		{50, PrecisionAccuracy, 3, 52.521},
		{50, PrecisionCoarse, 1, 52.5},
		{3000, PrecisionAccuracy, 1, 52.5},
		{200000, PrecisionAccuracy, 0, 53},
		{0, PrecisionAccuracy, 0, 53}, // accuracy not reported: whole degrees only
	}
	for _, c := range cases {
		lat, lon, d := roundCoords(52.52064, 13.40954, c.acc, c.precision)
		if lat == nil || lon == nil || d != c.wantDec || *lat != c.wantLat {
			t.Errorf("acc %v %s: got %v,%v d=%d", c.acc, c.precision, lat, lon, d)
		}
	}
	if lat, _, _ := roundCoords(52.5, 13.4, 10, PrecisionHidden); lat != nil {
		t.Error("hidden precision returned coordinates")
	}
	if lat, _, _ := roundCoords(95, 13.4, 10, PrecisionAccuracy); lat != nil {
		t.Error("invalid latitude accepted")
	}
	if accuracyText(3200) != "±3 km" || accuracyText(850) != "±850 m" || accuracyText(0) != "accuracy not reported" {
		t.Error("accuracy text")
	}
}

// fakeBus mocks the system D-Bus and GeoClue2.
type fakeBus struct {
	mu         sync.Mutex
	running    bool
	installed  bool
	startErr   error
	location   map[string]any // Location properties; nil means no signal
	calls      []string
	props      map[string]any
	sig        chan []any
	agentErr   error
	oldAPI     bool
	agentLevel uint32
}

func (f *fakeBus) Call(_ context.Context, dest, path, method string, args ...any) ([]any, error) {
	f.mu.Lock()
	f.calls = append(f.calls, method)
	f.mu.Unlock()
	switch method {
	case "org.freedesktop.DBus.NameHasOwner":
		return []any{f.running}, nil
	case "org.freedesktop.DBus.ListActivatableNames":
		names := []string{"org.freedesktop.systemd1"}
		if f.installed {
			names = append(names, gcService)
		}
		return []any{names}, nil
	case gcMgrIface + ".AddAgent":
		if f.agentErr != nil {
			return nil, f.agentErr
		}
		return nil, nil
	case gcMgrIface + ".CreateClient":
		if f.oldAPI {
			return nil, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod", Body: []any{"no such method"}}
		}
		return []any{dbus.ObjectPath("/org/freedesktop/GeoClue2/Client/1")}, nil
	case gcMgrIface + ".GetClient":
		return []any{dbus.ObjectPath("/org/freedesktop/GeoClue2/Client/1")}, nil
	case gcCliIface + ".Start":
		if f.startErr != nil {
			return nil, f.startErr
		}
		if f.location != nil {
			f.sig <- []any{dbus.ObjectPath("/"), dbus.ObjectPath("/org/freedesktop/GeoClue2/Client/1/Location/0")}
		}
		return nil, nil
	}
	return nil, nil
}

func (f *fakeBus) Get(_, _, prop string) (any, error) {
	v, ok := f.location[strings.TrimPrefix(prop, gcLocIface+".")]
	if !ok {
		return nil, errors.New("no such property")
	}
	return v, nil
}

func (f *fakeBus) Set(_, _, prop string, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.props == nil {
		f.props = map[string]any{}
	}
	f.props[prop] = v
	return nil
}

func (f *fakeBus) Subscribe(string, string, string) (<-chan []any, error) {
	f.sig = make(chan []any, 1)
	return f.sig, nil
}

func (f *fakeBus) ExportAgent(level uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agentLevel = level
	return nil
}

func (f *fakeBus) Close() error { return nil }

func geoclueWith(bus *fakeBus, precision string) *geoclueLocator {
	return &geoclueLocator{enabled: true, precision: precision, wait: 50 * time.Millisecond, dial: func() (busConn, error) { return bus, nil }}
}

func TestGeoClue(t *testing.T) {
	ctx := context.Background()
	if r := (&geoclueLocator{}).locate(ctx); r.status != "disabled" {
		t.Errorf("disabled: %+v", r)
	}
	noBus := &geoclueLocator{enabled: true, dial: func() (busConn, error) { return nil, errors.New("no such file") }}
	if r := noBus.locate(ctx); r.status != "not-applicable" {
		t.Errorf("no bus: %+v", r)
	}
	if r := geoclueWith(&fakeBus{}, PrecisionCoarse).locate(ctx); r.status != "not-applicable" || !strings.Contains(r.detail, "not installed") {
		t.Errorf("not installed: %+v", r)
	}
	idle := &fakeBus{installed: true}
	if r := geoclueWith(idle, PrecisionCoarse).locate(ctx); r.status != "not-applicable" || !strings.Contains(r.detail, "does not start it") {
		t.Errorf("installed, not running: %+v", r)
	}
	for _, c := range idle.calls {
		if strings.HasPrefix(c, gcMgrIface) {
			t.Errorf("GeoClue was activated (%s) although it was not running", c)
		}
	}
	denied := &fakeBus{running: true, startErr: dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied", Body: []any{"'linuxlens' disallowed, no agent for UID 999"}}}
	if r := geoclueWith(denied, PrecisionCoarse).locate(ctx); r.status != "failed" || !strings.Contains(r.detail, "[linuxlens]") {
		t.Errorf("access denied: %+v", r)
	}
	notAgent := &fakeBus{running: true, agentErr: dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied", Body: []any{"linuxlens not allowed to act as agent"}}}
	if r := geoclueWith(notAgent, PrecisionCoarse).locate(ctx); r.status != "failed" || !strings.Contains(r.detail, "whitelist") {
		t.Errorf("agent refused: %+v", r)
	}
	for _, c := range notAgent.calls {
		if c == gcMgrIface+".CreateClient" {
			t.Error("client created although the agent was refused")
		}
	}
	silent := &fakeBus{running: true}
	if r := geoclueWith(silent, PrecisionCoarse).locate(ctx); r.status != "no-result" {
		t.Errorf("no location: %+v", r)
	}

	ok := &fakeBus{running: true, location: map[string]any{"Latitude": 48.85661, "Longitude": 2.35222, "Accuracy": 3200.0, "Description": "WiFi"}}
	r := geoclueWith(ok, PrecisionCoarse).locate(ctx)
	if r.status != "used" || r.loc.KindLabel != "GeoClue estimate ±3 km" || !r.loc.Approximate || r.loc.Place != "" || !strings.Contains(r.loc.Source, "WiFi") {
		t.Fatalf("location: %+v", r)
	}
	if r.loc.Latitude == nil || *r.loc.Latitude != 48.9 || *r.loc.Longitude != 2.4 || r.loc.Decimals != 1 {
		t.Fatalf("coarse rounding: %v %v %d", r.loc.Latitude, r.loc.Longitude, r.loc.Decimals)
	}
	if strings.Contains(strings.ToLower(r.loc.KindLabel+r.loc.Detail), "gps fix") && !strings.Contains(r.loc.Detail, "not a GPS fix") {
		t.Error("GeoClue result described as GPS")
	}
	if ok.agentLevel != gcAccuracyCity {
		t.Errorf("agent max accuracy = %d, want city level", ok.agentLevel)
	}
	if ok.props[gcCliIface+".DesktopId"] != "linuxlens" || ok.props[gcCliIface+".RequestedAccuracyLevel"] != gcAccuracyCity {
		t.Errorf("client properties: %+v", ok.props)
	}
	joined := strings.Join(ok.calls, " ")
	if !strings.Contains(joined, gcCliIface+".Stop") || !strings.Contains(joined, gcMgrIface+".DeleteClient") {
		t.Errorf("client not cleaned up: %v", ok.calls)
	}
	old := &fakeBus{running: true, oldAPI: true, location: map[string]any{"Latitude": 1.0, "Longitude": 2.0, "Accuracy": 5000.0}}
	if r := geoclueWith(old, PrecisionCoarse).locate(ctx); r.status != "used" {
		t.Errorf("GetClient fallback for old GeoClue: %+v", r)
	}
	hidden := &fakeBus{running: true, location: map[string]any{"Latitude": 48.85661, "Longitude": 2.35222, "Accuracy": 20.0}}
	if r := geoclueWith(hidden, PrecisionHidden).locate(ctx); r.status != "used" || r.loc.Latitude != nil {
		t.Errorf("hidden precision: %+v", r)
	}
	bad := &fakeBus{running: true, location: map[string]any{"Latitude": 123.0, "Longitude": 2.0, "Accuracy": 20.0}}
	if r := geoclueWith(bad, PrecisionAccuracy).locate(ctx); r.status != "failed" {
		t.Errorf("invalid position accepted: %+v", r)
	}
}

func TestIPLocator(t *testing.T) {
	calls := 0
	body := `{"ip":"203.0.113.9","city":"Pune","region":"Maharashtra","country":"IN","loc":"18.5196,73.8554"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.Write([]byte(body)) }))
	defer srv.Close()
	off := newIPLocator("")
	if r := off.locate(context.Background()); r.status != "disabled" || calls != 0 {
		t.Fatalf("default must be off with no request: %+v", r)
	}
	if r := newIPLocator("geoplugin").locate(context.Background()); r.status != "failed" {
		t.Fatalf("unknown service accepted: %+v", r)
	}
	l := newIPLocator("ipinfo")
	l.url, l.http = srv.URL, srv.Client()
	r := l.locate(context.Background())
	if r.status != "used" || r.loc.Place != "Pune, Maharashtra, IN" || !r.loc.Approximate || r.loc.External == "" || r.loc.Latitude != nil {
		t.Fatalf("estimate: %+v", r)
	}
	if !strings.Contains(r.loc.KindLabel, "estimate") {
		t.Errorf("IP result not labelled as an estimate: %q", r.loc.KindLabel)
	}
	l.locate(context.Background())
	if calls != 1 {
		t.Fatalf("result not cached: %d calls", calls)
	}
	for _, b := range []string{`{"bogon":true}`, `{"city":"<script>"}`, `not json`} {
		body = b
		l := newIPLocator("ipinfo")
		l.url, l.http = srv.URL, srv.Client()
		if r := l.locate(context.Background()); r.status == "used" {
			t.Errorf("%s accepted: %+v", b, r)
		}
	}
}

func TestCollectorAdminLocationWinsWithoutNetwork(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"sys/class/dmi/id/sys_vendor": "Amazon EC2\n"})
	calls := 0
	c := NewCollector(Config{Location: "Mumbai DC, cage 4", CloudMetadata: true, GeoClue: true, IPGeolocation: "ipinfo"})
	c.root = root
	c.metadata = fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { calls++ })
	c.geoclue.dial = func() (busConn, error) { t.Error("GeoClue contacted"); return nil, errors.New("x") }
	c.ipLocator.url = "http://192.0.2.1/"
	loc, src := c.locate(context.Background(), now)
	if loc.Kind != "administrator" || loc.Place != "Mumbai DC, cage 4" || loc.Provider == "" || src.Status != StatusOK || calls != 0 {
		t.Fatalf("got %+v %+v calls=%d", loc, src, calls)
	}
	for _, ch := range loc.Checked[1:] {
		if ch.Status != "skipped" {
			t.Errorf("%s ran after the administrator setting answered", ch.ID)
		}
	}
}

func TestGeoClueAgentApprovesOnlyLinuxLens(t *testing.T) {
	if ok, _, _ := (gcAgent{}).AuthorizeApp("org.example.other", 8); ok {
		t.Error("agent approved another application")
	}
	if ok, lvl, _ := (gcAgent{}).AuthorizeApp(gcDesktopID, 4); !ok || lvl != 4 {
		t.Error("agent refused LinuxLens")
	}
}
