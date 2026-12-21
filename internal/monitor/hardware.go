package monitor

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func collectPowerSources(root string, now time.Time) ([]PowerSource, Source) {
	paths, _ := filepath.Glob(filepath.Join(root, "sys/class/power_supply/*"))
	sources := []PowerSource{}
	for _, path := range paths {
		kind := strings.TrimSpace(read(filepath.Join(path, "type")))
		switch strings.ToLower(kind) {
		case "mains", "usb", "usb_c", "ups":
		default:
			continue
		}
		value, err := os.ReadFile(filepath.Join(path, "online"))
		if err != nil { continue }
		state := strings.TrimSpace(string(value))
		if state != "0" && state != "1" { continue }
		sources = append(sources, PowerSource{Name: filepath.Base(path), Kind: kind, Online: state == "1", HasOnline: true})
	}
	if len(sources) == 0 {
		return sources, unavailable("/sys/class/power_supply", "This machine does not expose an external power or UPS online status.", "A power-loss alert needs a battery-backed system, supported UPS signal, or an external monitor that stays online.", now)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
	return sources, ok("/sys/class/power_supply", now)
}

// parseCPUInfo reads the processor model and topology from /proc/cpuinfo text.
func parseCPUInfo(text string, logical int) CPUInfo {
	info := CPUInfo{Logical: logical}
	cores := map[string]bool{}
	sockets := map[string]bool{}
	physical, coreID := "", ""
	var mhzSum float64
	var mhzCount int
	flush := func() {
		if coreID != "" {
			cores[physical+"/"+coreID] = true
		}
		if physical != "" {
			sockets[physical] = true
		}
		physical, coreID = "", ""
	}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			if strings.TrimSpace(line) == "" {
				flush()
			}
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "model name", "cpu model":
			if info.Model == "" {
				info.Model = value
			}
		case "Model", "Hardware": // Raspberry Pi and other ARM boards
			if info.Model == "" && value != "" {
				info.Model = value
			}
		case "physical id":
			physical = value
		case "core id":
			coreID = value
		case "cpu MHz":
			if v, err := strconv.ParseFloat(value, 64); err == nil && v > 0 {
				mhzSum += v
				mhzCount++
			}
		}
	}
	flush()
	info.Cores, info.Sockets = len(cores), len(sockets)
	if mhzCount > 0 {
		info.CurrentMHz = mhzSum / float64(mhzCount)
		info.FreqSource = "/proc/cpuinfo (on virtual machines this is often the nominal speed)"
	}
	return info
}

// readCPUFreq averages scaling_cur_freq and takes the highest cpuinfo_max_freq (kHz).
func readCPUFreq(root string) (current, max float64, ok bool) {
	dirs, _ := filepath.Glob(filepath.Join(root, "sys/devices/system/cpu/cpu[0-9]*/cpufreq"))
	var sum float64
	var n int
	for _, d := range dirs {
		if v, err := strconv.ParseFloat(read(filepath.Join(d, "scaling_cur_freq")), 64); err == nil && v > 0 {
			sum += v / 1000
			n++
		}
		if v, err := strconv.ParseFloat(read(filepath.Join(d, "cpuinfo_max_freq")), 64); err == nil && v/1000 > max {
			max = v / 1000
		}
	}
	if n == 0 {
		return 0, max, false
	}
	return sum / float64(n), max, true
}

func collectCPUInfo(root string, logical int, now time.Time) (CPUInfo, Source) {
	text, err := os.ReadFile(filepath.Join(root, "proc/cpuinfo"))
	if err != nil {
		return CPUInfo{Logical: logical}, unavailable("/proc/cpuinfo", "/proc/cpuinfo could not be read.", "", now)
	}
	info := parseCPUInfo(string(text), logical)
	if info.Model == "" {
		if m := strings.TrimRight(read(filepath.Join(root, "sys/firmware/devicetree/base/model")), "\x00"); m != "" {
			info.Model = m
		}
	}
	if cur, max, ok := readCPUFreq(root); ok {
		info.CurrentMHz, info.MaxMHz, info.FreqSource = cur, max, "cpufreq (/sys/devices/system/cpu)"
	}
	src := ok("/proc/cpuinfo, /sys/devices/system/cpu", now)
	if info.Model == "" {
		src.Status = StatusPartial
		src.Reason = "The processor does not report a model name (common on some ARM servers)."
	}
	return info, src
}

// bootTime reads btime (seconds since the epoch) from /proc/stat text.
func bootTime(stat string) time.Time {
	for _, line := range strings.Split(stat, "\n") {
		if strings.HasPrefix(line, "btime ") {
			if v, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil {
				return time.Unix(v, 0)
			}
		}
	}
	return time.Time{}
}
