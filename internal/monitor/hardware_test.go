package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTree creates files under root from a path -> content map.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

var now = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

func TestThermalNoSensors(t *testing.T) {
	th, src := collectThermal(t.TempDir(), now)
	if th.CPU != nil || len(th.Readings) != 0 || src.Status != StatusUnavailable {
		t.Fatalf("got %+v / %+v", th, src)
	}
	if !strings.Contains(src.Hint, "cloud") {
		t.Errorf("hint should explain cloud VMs: %q", src.Hint)
	}
}

func TestThermalIntelWithCoresAndDuplicateZone(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"sys/class/hwmon/hwmon0/name":        "coretemp\n",
		"sys/class/hwmon/hwmon0/temp1_input": "52000\n",
		"sys/class/hwmon/hwmon0/temp1_label": "Package id 0\n",
		"sys/class/hwmon/hwmon0/temp1_max":   "80000\n",
		"sys/class/hwmon/hwmon0/temp1_crit":  "100000\n",
		"sys/class/hwmon/hwmon0/temp2_input": "49000\n",
		"sys/class/hwmon/hwmon0/temp2_label": "Core 0\n",
		"sys/class/hwmon/hwmon0/temp3_input": "55000\n",
		"sys/class/hwmon/hwmon0/temp3_label": "Core 1\n",
		"sys/class/hwmon/hwmon1/name":        "nvme\n",
		"sys/class/hwmon/hwmon1/temp1_input": "38850\n",
		"sys/class/hwmon/hwmon1/temp1_label": "Composite\n",
		"sys/class/hwmon/hwmon2/name":        "nvme\n",
		"sys/class/hwmon/hwmon2/temp1_input": "41000\n",
		"sys/class/hwmon/hwmon2/temp1_label": "Composite\n",
		// Same CPU sensor exposed again as a thermal zone: must not be duplicated.
		"sys/class/thermal/thermal_zone0/type": "x86_pkg_temp\n",
		"sys/class/thermal/thermal_zone0/temp": "52000\n",
		// A generic ACPI zone must not be called the CPU.
		"sys/class/thermal/thermal_zone1/type":              "acpitz\n",
		"sys/class/thermal/thermal_zone1/temp":              "27800\n",
		"sys/class/thermal/thermal_zone1/trip_point_0_type": "critical\n",
		"sys/class/thermal/thermal_zone1/trip_point_0_temp": "105000\n",
	})
	th, src := collectThermal(root, now)
	if src.Status != StatusOK {
		t.Fatalf("status %s: %s", src.Status, src.Reason)
	}
	if th.CPU == nil || th.CPU.Label != "CPU package" || th.CPU.Celsius != 52 || th.CPU.Status != "normal" {
		t.Fatalf("CPU = %+v", th.CPU)
	}
	labels := map[string]TempReading{}
	for _, r := range th.Readings {
		labels[r.Label] = r
	}
	if len(th.Readings) != 5 {
		t.Errorf("readings = %d (%v), want 5: package, 2 drives, ACPI zone, hottest core", len(th.Readings), labels)
	}
	if r, ok := labels["NVMe drive #2"]; !ok || r.Celsius != 41 {
		t.Errorf("second NVMe drive missing or wrong: %v", labels)
	}
	if r := labels["ACPI thermal zone (location not specified)"]; r.Kind != "board" || r.Critical == nil || *r.Critical != 105 {
		t.Errorf("acpitz = %+v", r)
	}
	if r, ok := labels["Hottest CPU core (Core 1, of 2)"]; !ok || r.Celsius != 55 {
		t.Errorf("core summary missing: %v", labels)
	}
}

func TestThermalUnitsBadValuesAndThresholds(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"sys/class/hwmon/hwmon0/name":        "k10temp\n",
		"sys/class/hwmon/hwmon0/temp1_input": "93500\n", // millidegrees -> 93.5 °C
		"sys/class/hwmon/hwmon0/temp1_label": "Tctl\n",
		"sys/class/hwmon/hwmon0/temp1_crit":  "100000\n",
		"sys/class/hwmon/hwmon1/name":        "acpitz\n",
		"sys/class/hwmon/hwmon1/temp1_input": "0\n", // placeholder: ignored
		"sys/class/hwmon/hwmon2/name":        "weird\n",
		"sys/class/hwmon/hwmon2/temp1_input": "127000\n", // disconnected sensor: ignored
		"sys/class/hwmon/hwmon2/temp2_input": "garbage\n",
		"sys/class/hwmon/hwmon2/temp3_input": "-5000\n",
		"sys/class/hwmon/hwmon3/name":        "cpu_thermal\n",
		"sys/class/hwmon/hwmon3/temp1_input": "61000\n",
		"sys/class/hwmon/hwmon3/temp1_crit":  "9999999\n", // implausible threshold: ignored
	})
	th, _ := collectThermal(root, now)
	if len(th.Readings) != 2 {
		t.Fatalf("readings = %+v, want 2 valid ones", th.Readings)
	}
	tctl := th.Readings[0]
	if tctl.Celsius != 93.5 || tctl.Status != "high" {
		t.Errorf("Tctl = %+v, want 93.5 °C and 'high' (within 10 °C of critical)", tctl)
	}
	if pi := th.Readings[1]; pi.Critical != nil || pi.Status != "no-threshold" {
		t.Errorf("cpu_thermal = %+v, want no threshold and no warning", pi)
	}
	if th.CPU == nil || th.CPU.Celsius != 93.5 {
		t.Errorf("CPU = %+v", th.CPU)
	}
}

func TestThermalOnlyAmbiguousZone(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"sys/class/thermal/thermal_zone0/type": "acpitz\n",
		"sys/class/thermal/thermal_zone0/temp": "40000\n",
	})
	th, src := collectThermal(root, now)
	if th.CPU != nil {
		t.Errorf("ambiguous zone reported as CPU: %+v", th.CPU)
	}
	if src.Status != StatusPartial || len(th.Readings) != 1 {
		t.Errorf("status %s, readings %d", src.Status, len(th.Readings))
	}
}

func TestTempStatusCritical(t *testing.T) {
	crit := 90.0
	r := TempReading{Celsius: 91, Critical: &crit}
	tempStatus(&r)
	if r.Status != "critical" {
		t.Errorf("status %s", r.Status)
	}
}

func TestParseCPUInfo(t *testing.T) {
	x86 := "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Gold 6338\ncpu MHz\t\t: 2000.000\nphysical id\t: 0\ncore id\t\t: 0\n\n" +
		"processor\t: 1\nmodel name\t: Intel(R) Xeon(R) Gold 6338\ncpu MHz\t\t: 3000.000\nphysical id\t: 0\ncore id\t\t: 0\n\n" +
		"processor\t: 2\nmodel name\t: Intel(R) Xeon(R) Gold 6338\ncpu MHz\t\t: 2500.000\nphysical id\t: 1\ncore id\t\t: 0\n"
	info := parseCPUInfo(x86, 3)
	if info.Model != "Intel(R) Xeon(R) Gold 6338" || info.Cores != 2 || info.Sockets != 2 || info.CurrentMHz != 2500 {
		t.Errorf("x86: %+v", info)
	}
	pi := "processor\t: 0\nBogoMIPS\t: 108.00\n\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n"
	if info := parseCPUInfo(pi, 4); info.Model != "BCM2835" || info.Cores != 0 {
		t.Errorf("pi: %+v", info)
	}
}

func TestCPUFreqAndDeviceTreeModel(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"proc/cpuinfo":                                         "processor\t: 0\nBogoMIPS\t: 50.00\n",
		"sys/firmware/devicetree/base/model":                   "Raspberry Pi 5 Model B\x00",
		"sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq": "1500000\n",
		"sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq": "2400000\n",
		"sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq": "2500000\n",
	})
	info, src := collectCPUInfo(root, 2, now)
	if info.Model != "Raspberry Pi 5 Model B" || info.CurrentMHz != 2000 || info.MaxMHz != 2400 || src.Status != StatusOK {
		t.Errorf("got %+v %+v", info, src)
	}
	if _, src := collectCPUInfo(t.TempDir(), 1, now); src.Status != StatusUnavailable {
		t.Errorf("missing cpuinfo status %s", src.Status)
	}
}

func TestBootTime(t *testing.T) {
	if got := bootTime("cpu 1 2 3\nbtime 1797321600\nprocesses 5"); got.Unix() != 1797321600 {
		t.Errorf("got %v", got)
	}
	if !bootTime("cpu 1").IsZero() {
		t.Error("missing btime should be zero")
	}
}

func TestParseNetDevAndLink(t *testing.T) {
	dev := "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"  eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n"
	c := parseNetDev(dev)["eth0"]
	if c.rxBytes != 1000 || c.rxPackets != 10 || c.rxErrs != 1 || c.rxDrop != 2 || c.txBytes != 2000 || c.txPackets != 20 || c.txErrs != 3 || c.txDrop != 4 {
		t.Errorf("got %+v", c)
	}
	root := t.TempDir()
	writeTree(t, root, map[string]string{"sys/class/net/eth0/operstate": "up\n", "sys/class/net/eth0/speed": "1000\n", "sys/class/net/eth1/speed": "-1\n"})
	if s, sp := linkInfo(root, "eth0"); s != "up" || sp != 1000 {
		t.Errorf("eth0 %s %d", s, sp)
	}
	if s, sp := linkInfo(root, "eth1"); s != "unknown" || sp != -1 {
		t.Errorf("eth1 %s %d", s, sp)
	}
}

func TestDetectProvider(t *testing.T) {
	cases := []struct {
		d    dmiInfo
		want string
	}{
		{dmiInfo{SysVendor: "Amazon EC2", ProductName: "m6i.large"}, "aws"},
		{dmiInfo{SysVendor: "Xen", BIOSVersion: "4.11.amazon"}, "aws"},
		{dmiInfo{SysVendor: "Google", ProductName: "Google Compute Engine"}, "gcp"},
		{dmiInfo{SysVendor: "Microsoft Corporation", ProductName: "Virtual Machine", AssetTag: azureAssetTag}, "azure"},
		{dmiInfo{SysVendor: "DigitalOcean", ProductName: "Droplet"}, "digitalocean"},
		{dmiInfo{SysVendor: "QEMU", AssetTag: "OracleCloud.com"}, "oracle"},
		{dmiInfo{SysVendor: "Hetzner", ProductName: "vServer"}, "hetzner"},
		{dmiInfo{SysVendor: "QEMU", ProductName: "Standard PC (Q35 + ICH9, 2009)"}, ""},
		{dmiInfo{SysVendor: "Microsoft Corporation", ProductName: "Virtual Machine"}, ""}, // Hyper-V, not Azure
		{dmiInfo{SysVendor: "Dell Inc.", ProductName: "PowerEdge R650"}, ""},
	}
	for _, c := range cases {
		p, found := detectProvider(c.d)
		if (c.want == "" && found) || (c.want != "" && p.ID != c.want) {
			t.Errorf("%+v: got %q (found=%v), want %q", c.d, p.ID, found, c.want)
		}
	}
	if hv := hypervisorName(dmiInfo{SysVendor: "QEMU"}); hv == "" {
		t.Error("QEMU not recognised as a VM")
	}
}

// fakeMetadata serves canned responses; tests never reach a real metadata service.
func fakeMetadata(t *testing.T, handler http.HandlerFunc) *metadataClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := newMetadataClient()
	c.base = srv.URL
	return c
}

func TestMetadataAWSUsesIMDSv2(t *testing.T) {
	c := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" && r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "":
			w.Write([]byte("TOKEN"))
		case r.Header.Get("X-aws-ec2-metadata-token") != "TOKEN":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/latest/meta-data/placement/region":
			w.Write([]byte("ap-south-1"))
		case r.URL.Path == "/latest/meta-data/placement/availability-zone":
			w.Write([]byte("ap-south-1a"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	region, zone, err := c.region(context.Background(), providerAWS)
	if err != nil || region != "ap-south-1" || zone != "ap-south-1a" {
		t.Errorf("got %q %q %v", region, zone, err)
	}
}

func TestMetadataGCPAndAzure(t *testing.T) {
	gcp := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
		w.Write([]byte("projects/123456/zones/us-central1-b"))
	})
	if region, zone, err := gcp.region(context.Background(), providerGCP); err != nil || region != "us-central1" || zone != "us-central1-b" {
		t.Errorf("gcp: %q %q %v", region, zone, err)
	}
	azure := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/location") {
			w.Write([]byte("centralindia"))
		}
	})
	if region, _, err := azure.region(context.Background(), providerAzure); err != nil || region != "centralindia" {
		t.Errorf("azure: %q %v", region, err)
	}
}

func TestMetadataRejectsOddResponsesAndRedirects(t *testing.T) {
	c := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metadata/v1/region" {
			w.Write([]byte("<html>captive portal</html>"))
			return
		}
		http.Redirect(w, r, "http://example.com/", http.StatusFound)
	})
	if _, _, err := c.region(context.Background(), providerDigitalOcean); err == nil {
		t.Error("HTML response accepted as a region")
	}
	if _, _, err := c.region(context.Background(), providerHetzner); err == nil {
		t.Error("redirect followed or accepted")
	}
}

func TestCollectLocation(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"sys/class/dmi/id/sys_vendor": "DigitalOcean\n", "sys/class/dmi/id/product_name": "Droplet\n"})
	calls := 0
	c := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { calls++; w.Write([]byte("blr1")) })

	loc, src := collectLocation(context.Background(), root, true, c, now)
	if loc.Region != "blr1" || loc.Method != "cloud-metadata" || src.Status != StatusOK {
		t.Errorf("metadata: %+v %+v", loc, src)
	}

	calls = 0
	loc, src = collectLocation(context.Background(), root, false, c, now)
	if calls != 0 || loc.Region != "" || loc.Provider != "DigitalOcean" || !strings.Contains(src.Reason, "off") {
		t.Errorf("disabled: calls=%d %+v %+v", calls, loc, src)
	}

	down := fakeMetadata(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	loc, src = collectLocation(context.Background(), root, true, down, now)
	if loc.Region != "" || loc.Provider != "DigitalOcean" || src.Status != StatusPartial {
		t.Errorf("unavailable metadata: %+v %+v", loc, src)
	}

	// Not a cloud: no request at all, and location stays unknown.
	calls = 0
	bare := t.TempDir()
	writeTree(t, bare, map[string]string{"sys/class/dmi/id/sys_vendor": "Dell Inc.\n"})
	loc, _ = collectLocation(context.Background(), bare, true, c, now)
	if calls != 0 || loc.Provider != "" || loc.Region != "" || loc.Method != "none" {
		t.Errorf("bare metal: calls=%d %+v", calls, loc)
	}
	if _, src := collectLocation(context.Background(), t.TempDir(), true, c, now); src.Status != StatusUnavailable || calls != 0 {
		t.Errorf("no DMI: %+v calls=%d", src, calls)
	}
}

func TestPackageParsers(t *testing.T) {
	apt := []string{
		"Reading package lists...",
		"Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])",
		"Inst curl [7.81.0-1ubuntu1.13] (7.81.0-1ubuntu1.15 Ubuntu:22.04/jammy-updates [amd64])",
		"Conf libssl3 (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])",
	}
	if total, sec := countAptUpgrades(apt); total != 2 || sec != 1 {
		t.Errorf("apt: %d %d", total, sec)
	}
	dnf := []string{"", "kernel.x86_64    5.14.0-362.el9    baseos", "openssl.x86_64   1:3.0.7-25.el9   baseos", "Obsoleting Packages", "foo.noarch 1 repo"}
	if n := countDnfUpdates(dnf); n != 2 {
		t.Errorf("dnf: %d", n)
	}
	if got := parseRPMLast([]string{"openssl-3.0.7-25.el9.x86_64           Tue Dec  8 09:30:00 2026"}); got.Day() != 8 || got.Hour() != 9 {
		t.Errorf("rpm --last: %v", got)
	}
	if !parseRPMLast([]string{"garbage"}).IsZero() {
		t.Error("garbage parsed as a time")
	}
}

func TestFailedFromJournal(t *testing.T) {
	lines := []string{
		`{"__REALTIME_TIMESTAMP":"1000","MESSAGE_ID":"` + msgUnitFailed + `","UNIT":"backup.service","MESSAGE":"backup.service: Failed with result 'exit-code'."}`,
		`{"__REALTIME_TIMESTAMP":"1000","MESSAGE_ID":"` + msgUnitFailed + `","UNIT":"nginx.service","MESSAGE":"nginx.service: Failed."}`,
		`{"__REALTIME_TIMESTAMP":"2000","MESSAGE_ID":"` + msgUnitStarted + `","UNIT":"nginx.service","MESSAGE":"Started nginx."}`,
		`{"__REALTIME_TIMESTAMP":"3000","MESSAGE_ID":"` + msgUnitFailed + `","UNIT":"ssh.service","MESSAGE":"ssh.service: Failed."}`,
		`not json`,
	}
	got := failedFromJournal(lines)
	if len(got) != 2 || got[0].Name != "backup.service" || got[1].Name != "ssh.service" || got[1].Severity != "critical" {
		t.Errorf("got %+v", got)
	}
}

func TestSystemctlHint(t *testing.T) {
	if h := systemctlHint("Failed to list units: Transport endpoint is not connected"); !strings.Contains(h, "DynamicUser") {
		t.Errorf("hint: %q", h)
	}
	if h := systemctlHint("Failed to connect to bus: No such file or directory"); !strings.Contains(h, "dbus.socket") {
		t.Errorf("hint: %q", h)
	}
}

func TestPackagesDisabledStillReportsTimes(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"var/lib/dpkg/status": "Package: x\n", "var/lib/apt/lists/x": ""})
	if _, err := os.Stat("/usr/bin/apt-get"); err != nil {
		t.Skip("apt-get not installed on this test machine")
	}
	p, src := collectPackages(context.Background(), root, false, now)
	if src.Status != StatusDisabled || p.Updates != -1 || p.LastChange.IsZero() {
		t.Errorf("got %+v %+v", p, src)
	}
}

func TestOptionalFeaturesOffAndPending(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"sys/class/dmi/id/sys_vendor": "Amazon EC2\n"})
	c := NewCollector(Config{Probes: false, CloudMetadata: false, PackageUpdates: false})
	c.root = root
	s := c.Collect(context.Background(), false)
	if got := s.Sources["probes"].Status; got != StatusDisabled {
		t.Fatalf("probes status = %q, want disabled", got)
	}
	for _, key := range []string{"location", "packages"} {
		if got := s.Sources[key].Status; got != StatusPending {
			t.Fatalf("%s before background run = %q, want pending", key, got)
		}
	}
	if s.Packages.Updates != -1 || s.Packages.Security != -1 {
		t.Fatalf("pending package counts must be unknown (-1), got %+v", s.Packages)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartBackground(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		s = c.Collect(context.Background(), false)
		if s.Sources["location"].Status != StatusPending && s.Sources["packages"].Status != StatusPending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background checks did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Location.Provider == "" || s.Location.Region != "" || s.Location.Method == "cloud-metadata" {
		t.Fatalf("metadata off must give provider only, got %+v", s.Location)
	}
	if !strings.Contains(s.Sources["location"].Reason, "LINUXLENS_CLOUD_METADATA") {
		t.Fatalf("location reason should name the setting: %+v", s.Sources["location"])
	}
	if st := s.Sources["packages"].Status; st == StatusOK {
		t.Fatalf("package update counts must not run when disabled, got %q", st)
	}
}
