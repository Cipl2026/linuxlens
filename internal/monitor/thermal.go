package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Temperatures outside this range are treated as invalid. Disconnected
// sensors commonly report 0, -128 or 127/128 °C.
const (
	minValidCelsius = 0.5
	maxValidCelsius = 126.5
)

func readMilliCelsius(path string) (float64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	if err != nil {
		return 0, false
	}
	c := v / 1000
	if c < minValidCelsius || c > maxValidCelsius {
		return 0, false
	}
	return c, true
}

// readThreshold returns a sensor threshold only when it is plausible.
func readThreshold(path string) *float64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	if err != nil {
		return nil
	}
	c := v / 1000
	if c < 40 || c > 150 {
		return nil
	}
	return &c
}

// classifyHwmon names a hwmon reading. Only drivers known to measure the
// processor are labelled as CPU.
func classifyHwmon(chip, label string) (kind, name string) {
	l := strings.TrimSpace(label)
	lower := strings.ToLower(l)
	switch chip {
	case "coretemp":
		switch {
		case strings.HasPrefix(lower, "package id"):
			return "cpu", "CPU package" + suffixAfter(l, "Package id")
		case strings.HasPrefix(lower, "physical id"):
			return "cpu", "CPU package" + suffixAfter(l, "Physical id")
		case strings.HasPrefix(lower, "core"):
			return "cpu-core", l
		}
		return "cpu", "CPU (" + chipOrLabel(chip, l) + ")"
	case "k10temp", "zenpower":
		switch {
		case lower == "tdie":
			return "cpu", "CPU die (Tdie)"
		case lower == "tctl":
			return "cpu", "CPU control temperature (Tctl)"
		case strings.HasPrefix(lower, "tccd"):
			return "cpu-core", "CPU core complex " + strings.TrimSpace(l[4:])
		case l == "":
			return "cpu", "CPU (k10temp)"
		}
		return "cpu", "CPU " + l
	case "cpu_thermal", "cpu-thermal", "cpu":
		return "cpu", "CPU"
	case "nvme":
		if lower == "composite" || l == "" {
			return "drive", "NVMe drive"
		}
		return "drive", "NVMe drive (" + l + ")"
	case "drivetemp":
		return "drive", "Disk drive"
	case "amdgpu", "radeon", "nouveau", "i915", "xe":
		return "gpu", "Graphics (" + chip + ")"
	case "acpitz":
		return "board", "ACPI thermal zone (location not specified)"
	case "iwlwifi", "iwlwifi_1", "mt7921_phy0", "ath11k_hwmon":
		return "wireless", "Wi-Fi adapter"
	}
	if strings.HasPrefix(chip, "pch_") {
		return "chipset", "Chipset (" + chip + ")"
	}
	return "other", chipOrLabel(chip, l)
}

func suffixAfter(label, prefix string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(label, prefix), strings.ToLower(prefix)))
	if rest == "" || rest == "0" {
		return ""
	}
	return " " + rest
}

func chipOrLabel(chip, label string) string {
	switch {
	case chip != "" && label != "":
		return chip + " · " + label
	case label != "":
		return label
	case chip != "":
		return chip
	}
	return "Unnamed sensor"
}

// classifyZone names a /sys/class/thermal zone by its type.
func classifyZone(zoneType string) (kind, name string) {
	t := strings.ToLower(strings.TrimSpace(zoneType))
	switch {
	case t == "x86_pkg_temp":
		return "cpu", "CPU package"
	case t == "cpu-thermal" || t == "cpu_thermal" || t == "cpu":
		return "cpu", "CPU"
	case strings.HasPrefix(t, "soc"):
		return "other", "System-on-chip (" + zoneType + ")"
	case t == "acpitz":
		return "board", "ACPI thermal zone (location not specified)"
	case strings.HasPrefix(t, "pch_"):
		return "chipset", "Chipset (" + zoneType + ")"
	case strings.Contains(t, "gpu"):
		return "gpu", "Graphics (" + zoneType + ")"
	}
	return "other", zoneType
}

func tempStatus(r *TempReading) {
	switch {
	case r.Critical != nil && r.Celsius >= *r.Critical:
		r.Status = "critical"
	case r.High != nil && r.Celsius >= *r.High:
		r.Status = "high"
	case r.Critical != nil && r.Celsius >= *r.Critical-10:
		r.Status = "high" // within 10 °C of the sensor's own critical limit
	case r.Critical == nil && r.High == nil:
		r.Status = "no-threshold"
	default:
		r.Status = "normal"
	}
}

// collectThermal reads hwmon and thermal-zone sensors under root (normally "/").
func collectThermal(root string, now time.Time) (Thermal, Source) {
	result := Thermal{Readings: []TempReading{}}
	hwmonChips := map[string]bool{}
	var cores []TempReading

	hwmons, _ := filepath.Glob(filepath.Join(root, "sys/class/hwmon/hwmon*"))
	sort.Strings(hwmons)
	for _, dir := range hwmons {
		chip := read(filepath.Join(dir, "name"))
		inputs, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
		sort.Strings(inputs)
		for _, input := range inputs {
			c, ok := readMilliCelsius(input)
			if !ok {
				continue
			}
			base := strings.TrimSuffix(input, "_input")
			kind, name := classifyHwmon(chip, read(base+"_label"))
			r := TempReading{Label: name, Kind: kind, Chip: chip, Celsius: c, High: readThreshold(base + "_max"), Critical: readThreshold(base + "_crit"), Source: strings.TrimPrefix(input, root)}
			tempStatus(&r)
			hwmonChips[strings.ReplaceAll(chip, "-", "_")] = true
			if kind == "cpu-core" {
				cores = append(cores, r)
				continue
			}
			result.Readings = append(result.Readings, r)
		}
	}

	zones, _ := filepath.Glob(filepath.Join(root, "sys/class/thermal/thermal_zone*"))
	sort.Strings(zones)
	for _, dir := range zones {
		zoneType := read(filepath.Join(dir, "type"))
		norm := strings.ReplaceAll(strings.ToLower(zoneType), "-", "_")
		// The same sensor is often exposed both as a zone and as hwmon.
		if hwmonChips[norm] || (norm == "x86_pkg_temp" && hwmonChips["coretemp"]) {
			continue
		}
		c, ok := readMilliCelsius(filepath.Join(dir, "temp"))
		if !ok {
			continue
		}
		kind, name := classifyZone(zoneType)
		r := TempReading{Label: name, Kind: kind, Chip: zoneType, Celsius: c, Source: strings.TrimPrefix(filepath.Join(dir, "temp"), root)}
		trips, _ := filepath.Glob(filepath.Join(dir, "trip_point_*_type"))
		for _, tp := range trips {
			if read(tp) == "critical" {
				r.Critical = readThreshold(strings.TrimSuffix(tp, "_type") + "_temp")
			}
		}
		tempStatus(&r)
		result.Readings = append(result.Readings, r)
	}

	// Per-core readings are summarised as one row: the hottest core.
	if len(cores) > 0 {
		hottest := cores[0]
		for _, c := range cores[1:] {
			if c.Celsius > hottest.Celsius {
				hottest = c
			}
		}
		hottest.Kind = "cpu-cores"
		hottest.Label = fmt.Sprintf("Hottest CPU core (%s, of %d)", hottest.Label, len(cores))
		result.Readings = append(result.Readings, hottest)
	}

	// Number duplicate labels (several NVMe drives, multi-socket servers).
	counts := map[string]int{}
	for _, r := range result.Readings {
		counts[r.Label]++
	}
	seen := map[string]int{}
	for i, r := range result.Readings {
		if counts[r.Label] > 1 {
			seen[r.Label]++
			result.Readings[i].Label = fmt.Sprintf("%s #%d", r.Label, seen[r.Label])
		}
	}

	// The headline CPU temperature comes only from sensors known to be the CPU.
	rank := func(r TempReading) int {
		switch {
		case strings.HasPrefix(r.Label, "CPU package"), strings.HasPrefix(r.Label, "CPU die"):
			return 3
		case r.Kind == "cpu":
			return 2
		case r.Kind == "cpu-cores":
			return 1
		}
		return 0
	}
	for i := range result.Readings {
		r := result.Readings[i]
		if rank(r) == 0 {
			continue
		}
		if result.CPU == nil || rank(r) > rank(*result.CPU) || rank(r) == rank(*result.CPU) && r.Celsius > result.CPU.Celsius {
			result.CPU = &result.Readings[i]
		}
	}
	if result.CPU != nil {
		cp := *result.CPU
		result.CPU = &cp
	}

	switch {
	case len(result.Readings) == 0 && len(hwmons) == 0 && len(zones) == 0:
		return result, unavailable("/sys/class/hwmon, /sys/class/thermal", "This server exposes no temperature sensors.",
			"Most cloud and virtual machines do not expose CPU temperature, because the physical hardware belongs to the provider.", now)
	case len(result.Readings) == 0:
		return result, unavailable("/sys/class/hwmon, /sys/class/thermal", "Sensor files exist but none gave a valid temperature reading.",
			"Some virtual sensors always report 0 °C or a placeholder value; LinuxLens ignores those.", now)
	}
	src := ok("/sys/class/hwmon, /sys/class/thermal", now)
	if result.CPU == nil {
		src.Status = StatusPartial
		src.Reason = "Temperature sensors were found, but none is identified as the CPU."
		src.Hint = "Readings are shown under their own names. A generic thermal zone is not assumed to be the CPU."
	}
	return result, src
}
