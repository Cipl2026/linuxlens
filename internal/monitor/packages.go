package monitor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// countAptUpgrades counts "Inst" lines from `apt-get -s upgrade` and those
// coming from a security pocket.
func countAptUpgrades(lines []string) (total, security int) {
	for _, l := range lines {
		if !strings.HasPrefix(l, "Inst ") {
			continue
		}
		total++
		if strings.Contains(strings.ToLower(l), "-security") {
			security++
		}
	}
	return total, security
}

// countDnfUpdates counts package lines from `dnf check-update`.
func countDnfUpdates(lines []string) int {
	n := 0
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "Obsoleting") || strings.HasPrefix(t, "Security:") {
			break
		}
		f := strings.Fields(t)
		if len(f) == 3 && strings.Contains(f[0], ".") && !strings.HasSuffix(t, ":") {
			n++
		}
	}
	return n
}

// parseRPMLast reads the first line of `rpm -qa --last` (C locale).
func parseRPMLast(lines []string) time.Time {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		stamp := strings.Join(f[1:], " ")
		for _, layout := range []string{"Mon Jan _2 15:04:05 2006", "Mon Jan 2 15:04:05 2006", "Mon 02 Jan 2006 03:04:05 PM MST"} {
			if t, err := time.Parse(layout, stamp); err == nil {
				return t
			}
		}
		return time.Time{}
	}
	return time.Time{}
}

func modTime(path string) time.Time {
	if info, err := os.Stat(path); err == nil {
		return info.ModTime()
	}
	return time.Time{}
}

func runQuiet(ctx context.Context, name string, args ...string) ([]string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "DEBIAN_FRONTEND=noninteractive")
	out, err := cmd.Output()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		return nil, -1, err
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n"), code, nil
}

// collectPackages reports pending OS updates using only read-only, unprivileged
// queries. It never refreshes package lists or installs anything.
func collectPackages(ctx context.Context, root string, checkUpdates bool, now time.Time) (Packages, Source) {
	p := Packages{Updates: -1, Security: -1}
	_, aptErr := exec.LookPath("apt-get")
	_, rpmErr := exec.LookPath("rpm")
	switch {
	case aptErr == nil && fileExists(filepath.Join(root, "var/lib/dpkg/status")):
		p.Manager = "apt"
		p.ListsRefreshed = modTime(filepath.Join(root, "var/lib/apt/periodic/update-success-stamp"))
		if p.ListsRefreshed.IsZero() {
			p.ListsRefreshed = modTime(filepath.Join(root, "var/lib/apt/lists"))
		}
		p.LastChange = modTime(filepath.Join(root, "var/lib/dpkg/status"))
		if !checkUpdates {
			return p, Source{Status: StatusDisabled, Source: "dpkg/apt files", Reason: "Update counts are turned off (LINUXLENS_PACKAGE_UPDATES=false).", CollectedAt: now}
		}
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		// -s simulates only; NoLocking avoids needing root for the dpkg lock.
		lines, code, err := runQuiet(ctx, "apt-get", "-s", "-q", "-o", "Debug::NoLocking=true", "upgrade")
		if err != nil || code != 0 {
			return p, Source{Status: StatusPartial, Source: "apt-get -s upgrade", Reason: "apt could not simulate an upgrade as the LinuxLens user.",
				Hint: "Update counts are unavailable; last-refresh and last-change times are still shown.", CollectedAt: now}
		}
		p.Updates, p.Security = countAptUpgrades(lines)
		return p, ok("apt-get -s upgrade (simulation, package lists as last refreshed)", now)
	case rpmErr == nil:
		manager := "dnf"
		if _, err := exec.LookPath("dnf"); err != nil {
			manager = "yum"
		}
		p.Manager = manager
		if lines, code, err := runQuiet(ctx, "rpm", "-qa", "--last"); err == nil && code == 0 {
			p.LastChange = parseRPMLast(lines)
		}
		if !checkUpdates {
			return p, Source{Status: StatusDisabled, Source: "rpm database", Reason: "Update counts are turned off (LINUXLENS_PACKAGE_UPDATES=false).", CollectedAt: now}
		}
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		// -C uses only the existing cache: no downloads, no root needed.
		lines, code, err := runQuiet(ctx, manager, "-q", "-C", "check-update")
		if err != nil || (code != 0 && code != 100) {
			return p, Source{Status: StatusPartial, Source: manager + " -C check-update", Reason: manager + " could not check updates from its cache as the LinuxLens user (it usually needs a cache made by root).",
				Hint: "Update counts are unavailable; the last package change time is still shown.", CollectedAt: now}
		}
		p.Updates = 0
		if code == 100 {
			p.Updates = countDnfUpdates(lines)
		}
		return p, ok(manager+" -C check-update (cached metadata)", now)
	}
	return p, unavailable("package manager", "No supported package manager (apt, dnf, yum) was found.", "", now)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
