package monitor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const securityStatePath = "/var/lib/linuxlens/security-accounts.json"

func rooted(root, path string) string {
	if root == "" || root == "/" { return path }
	return filepath.Join(root, strings.TrimPrefix(path, string(filepath.Separator)))
}

func readAt(root, path string) (string, error) {
	b, err := os.ReadFile(rooted(root, path))
	if err != nil { return "", err }
	return string(b), nil
}

// parseSSHConfig follows Include directives in order and keeps the first
// global value for each directive, matching sshd's first-value behavior.
func parseSSHConfig(root, main string) (map[string]string, bool, error) {
	values := map[string]string{}
	seen := map[string]bool{}
	matchBlocks := false
	var parseFile func(string, int, *bool) error
	parseFile = func(name string, depth int, match *bool) error {
		if depth > 8 { return errors.New("sshd_config Include nesting exceeds 8 levels") }
		path := filepath.Clean(name)
		if seen[path] { return nil }; seen[path] = true
		f, err := os.Open(path); if err != nil { return err }; defer f.Close()
		scanner := bufio.NewScanner(f); scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
			fields := strings.Fields(line); if len(fields) == 0 { continue }
			key := strings.ToLower(fields[0])
			if key == "match" { *match = true; matchBlocks = true; continue }
			if *match { continue }
			if key == "include" {
				for _, pattern := range fields[1:] {
					if filepath.IsAbs(pattern) { pattern = rooted(root, pattern) } else { pattern = filepath.Join(filepath.Dir(path), pattern) }
					matches, _ := filepath.Glob(pattern); sort.Strings(matches)
					for _, include := range matches { if err := parseFile(include, depth+1, match); err != nil { return err } }
				}
				continue
			}
			if len(fields) > 1 { if _, ok := values[key]; !ok { values[key] = strings.ToLower(fields[1]) } }
		}
		return scanner.Err()
	}
	inMatch := false
	if err := parseFile(rooted(root, main), 0, &inMatch); err != nil { return values, matchBlocks, err }
	return values, matchBlocks, nil
}

func checkSSHConfig(root string, snap Snapshot) ([]SecurityFinding, bool) {
	values, hasMatch, err := parseSSHConfig(root, "/etc/ssh/sshd_config")
	if err != nil { return []SecurityFinding{{"ssh-config-unavailable", "info", "SSH configuration unavailable", "LinuxLens could not read /etc/ssh/sshd_config or one of its included files as the service user.", "Check permissions for the linuxlens service user."}}, false }
	defaults:=map[string]string{"permitrootlogin":"prohibit-password","passwordauthentication":"yes","permitemptypasswords":"no","kbdinteractiveauthentication":"yes","x11forwarding":"no","maxauthtries":"6"}
	for key,value:=range defaults{if _,ok:=values[key];!ok{values[key]=value}}
	findings := []SecurityFinding{}
	add := func(id, severity, title, detail, fix string) { findings = append(findings, SecurityFinding{id, severity, title, detail, fix}) }
	for _, item := range []struct{ key, bad, id, title, fix string }{
		{"permitrootlogin", "yes", "ssh-root-login", "SSH permits root sign-in", "Set PermitRootLogin no in sshd_config."},
		{"passwordauthentication", "yes", "ssh-password-auth", "SSH password sign-in is enabled", "Set PasswordAuthentication no after confirming key-based access works."},
		{"permitemptypasswords", "yes", "ssh-empty-passwords", "SSH permits empty passwords", "Set PermitEmptyPasswords no."},
		{"kbdinteractiveauthentication", "yes", "ssh-kbd-interactive", "SSH keyboard-interactive authentication is enabled", "Set KbdInteractiveAuthentication no unless a trusted MFA setup needs it."},
		{"x11forwarding", "yes", "ssh-x11-forwarding", "SSH X11 forwarding is enabled", "Set X11Forwarding no if remote graphical forwarding is not needed."},
	} { if values[item.key] == item.bad { add(item.id, "warn", item.title, item.key+" is set to "+item.bad+".", item.fix) } }
	if n, err := strconv.Atoi(values["maxauthtries"]); err == nil && n > 4 { add("ssh-auth-tries", "warn", "SSH allows many authentication attempts", fmt.Sprintf("MaxAuthTries is %d; values above 4 allow more guesses per connection.", n), "Set MaxAuthTries 4.") }
	if values["passwordauthentication"] == "yes" { for _, port := range snap.Listening { if port.Port == 22 && port.Exposure == "all" { add("ssh-public-password", "critical", "Public SSH accepts passwords", "Port 22 is listening on all interfaces while PasswordAuthentication is enabled.", "Disable password authentication or restrict SSH to a private network and trusted IPs."); break } } }
	if hasMatch { add("ssh-match-blocks", "info", "SSH Match blocks need manual review", "Match blocks were found; LinuxLens reports global first-value settings and does not evaluate per-user or per-address overrides.", "Review each Match block with sshd -T -C user=<user>,host=<host>,addr=<address>.") }
	if len(findings) == 0 { add("ssh-config-ok", "ok", "SSH global settings look reasonable", "No listed risky global SSH options were enabled.", "Continue reviewing SSH access when users or network rules change.") }
	return findings, true
}

func dangerousPort(port int) string {
	switch port {
	case 3306, 5432, 6379, 27017, 9200, 11211: return "database or cache"
	case 2375, 2376: return "Docker API"
	case 8080, 8443, 9000, 9090, 3000, 5601, 10000: return "admin or developer panel"
	default: return ""
	}
}

func portFindings(listening []ListenPort) ([]SecurityFinding, []ListenPort) {
	findings, exposed := []SecurityFinding{}, []ListenPort{}
	for _, port := range listening {
		if port.Exposure != "all" { continue }
		kind := dangerousPort(port.Port); if kind == "" { continue }
		exposed = append(exposed, port)
		findings = append(findings, SecurityFinding{fmt.Sprintf("port-%d", port.Port), "critical", "Potentially sensitive service is exposed", fmt.Sprintf("%s on port %d is listening on %s (%s).", kind, port.Port, port.Address, port.Service), fmt.Sprintf("Bind port %d to localhost/private interfaces or block it in the host and cloud firewalls.", port.Port)})
	}
	return findings, exposed
}

func parseAccounts(passwd, group string) ([]SecurityFinding, []string) {
	findings, users := []SecurityFinding{}, []string{}
	privileged := map[string][]string{}
	primaryGroups := map[string][]string{}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":"); if len(f) != 7 { continue }
		uid, err := strconv.Atoi(f[2]); if err != nil { continue }
		primaryGroups[f[3]] = append(primaryGroups[f[3]], f[0])
		users = append(users, f[0])
		if uid == 0 && f[0] != "root" { findings = append(findings, SecurityFinding{"uid0-"+f[0], "critical", "Another account has UID 0", fmt.Sprintf("Account %s also has full root identity.", f[0]), "Review /etc/passwd and remove UID 0 from any account that does not need it."}) }
		loginShell := f[6] != "" && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") && !strings.HasSuffix(f[6], "sync")
		if loginShell && uid > 0 && uid < 1000 { findings = append(findings, SecurityFinding{"system-login-"+f[0], "warn", "System account has a login shell", fmt.Sprintf("System account %s (UID %d) can start %s.", f[0], uid, f[6]), "Set the account shell to /usr/sbin/nologin if interactive sign-in is not required."}) }
	}
	for _, line := range strings.Split(group, "\n") {
		f := strings.Split(line, ":"); if len(f) < 4 { continue }
		if f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin" {
			members := strings.Split(f[3], ","); for i := range members { members[i] = strings.TrimSpace(members[i]) }
			members = append(members, primaryGroups[f[2]]...)
			members = uniqueSorted(members)
			if len(members) > 0 { privileged[f[0]] = members }
		}
	}
	for group, members := range privileged { sort.Strings(members); findings = append(findings, SecurityFinding{"privileged-group-"+group, "info", "Privileged group members", group+" members: "+strings.Join(members, ", "), "Review group membership with getent group "+group+"."}) }
	sort.Strings(users)
	return findings, users
}

type accountState struct { Users []string `json:"users"` }

func newAccountFinding(root string, users []string) (SecurityFinding, bool) {
	path := rooted(root, securityStatePath)
	data, err := os.ReadFile(path)
	if err == nil {
		var old accountState
		if json.Unmarshal(data, &old) == nil {
			previous := map[string]bool{}; for _, user := range old.Users { previous[user] = true }
			added := []string{}; for _, user := range users { if !previous[user] { added = append(added, user) } }
			if len(added) > 0 {
				sort.Strings(added)
				updated, marshalErr := json.Marshal(accountState{Users: users})
				if marshalErr != nil || os.WriteFile(path, updated, 0o640) != nil { return SecurityFinding{}, false }
				return SecurityFinding{"new-login-accounts", "warn", "New accounts appeared", "Accounts since the previous check: "+strings.Join(added, ", "), "Review local accounts with getent passwd."}, true
			}
		}
	} else if !os.IsNotExist(err) { return SecurityFinding{}, false }
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil { return SecurityFinding{}, false }
	data, err = json.Marshal(accountState{Users: users}); if err != nil { return SecurityFinding{}, false }
	if err := os.WriteFile(path, data, 0o640); err != nil { return SecurityFinding{}, false }
	return SecurityFinding{}, true
}

type SSHHour struct { Hour string `json:"hour"`; Failed int `json:"failed"`; Rejected int `json:"rejected"` }
type SSHOffender struct { IP string `json:"ip"`; Attempts int `json:"attempts"`; Users []string `json:"users"` }
type SecuritySSH struct { Hourly []SSHHour `json:"hourly"`; Offenders []SSHOffender `json:"offenders"`; DistinctIPs int `json:"distinctIPs"`; FailedThenSucceeded []string `json:"failedThenSucceeded"` }

func securitySSH(events []SSHEvent, known map[string]bool, now time.Time) (SecuritySSH, []SecurityFinding) {
	result := SecuritySSH{Hourly: []SSHHour{}, Offenders: []SSHOffender{}, FailedThenSucceeded: []string{}}
	byHour, byIP := map[string]*SSHHour{}, map[string]*SSHOffender{}
	failed, failedThenSucceeded := map[string]bool{}, map[string]bool{}
	findings := []SecurityFinding{}
	ordered := append([]SSHEvent(nil), events...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Time < ordered[j].Time })
	invalidUsers := map[string]bool{}
	for _, e := range ordered {
		when, err := time.ParseInLocation("2006-01-02 15:04:05", e.Time, now.Location()); if err != nil || when.Before(now.Add(-24*time.Hour)) { continue }
		ip := net.ParseIP(e.IP); if ip == nil { continue }
		hour := when.Format("2006-01-02 15:00")
		b := byHour[hour]; if b == nil { b = &SSHHour{Hour: hour}; byHour[hour] = b }
		person := byIP[e.IP]; if person == nil { person = &SSHOffender{IP: e.IP}; byIP[e.IP] = person }
		if e.User != "" { person.Users = append(person.Users, e.User) }
		switch e.Result {
		case "failed": b.Failed++; person.Attempts++; failed[e.IP] = true
		case "probe": b.Rejected++; person.Attempts++
		case "successful": if failed[e.IP] { failedThenSucceeded[e.IP] = true }
		}
		if e.Detail == "Unknown username" && e.User != "" && !known[e.User] && !invalidUsers[e.User] { invalidUsers[e.User] = true; findings = append(findings, SecurityFinding{"ssh-invalid-user-"+e.User, "info", "SSH attempts used an unknown account", "The local login name "+e.User+" appeared in rejected SSH attempts.", "Review SSH access logs; no change is needed if these are routine internet scans."}) }
	}
	result.DistinctIPs = len(byIP)
	for _, h := range byHour { result.Hourly = append(result.Hourly, *h) }
	sort.Slice(result.Hourly, func(i,j int) bool { return result.Hourly[i].Hour < result.Hourly[j].Hour })
	for ip, person := range byIP { person.Users = uniqueSorted(person.Users); if person.Attempts > 0 { result.Offenders = append(result.Offenders, *person) }; if failedThenSucceeded[ip] { result.FailedThenSucceeded = append(result.FailedThenSucceeded, ip) } }
	sort.Slice(result.Offenders, func(i,j int) bool { if result.Offenders[i].Attempts != result.Offenders[j].Attempts { return result.Offenders[i].Attempts > result.Offenders[j].Attempts }; return result.Offenders[i].IP < result.Offenders[j].IP })
	if len(result.Offenders) > 20 { result.Offenders = result.Offenders[:20] }
	sort.Strings(result.FailedThenSucceeded)
	if len(result.FailedThenSucceeded) > 0 { findings = append(findings, SecurityFinding{"ssh-failed-then-success", "critical", "An IP failed SSH authentication, then signed in", "Source IP(s): "+strings.Join(result.FailedThenSucceeded, ", "), "Verify each successful sign-in and rotate credentials if it was not expected."}) }
	return result, findings
}

func uniqueSorted(in []string) []string { seen:=map[string]bool{}; out:=[]string{}; for _, v := range in { if v!="" && !seen[v] {seen[v]=true; out=append(out,v)} }; sort.Strings(out); return out }

func unitActive(ctx context.Context, unit string) (bool, bool) {
	_, err := command(ctx, "systemctl", "is-active", "--quiet", unit)
	if err == nil { return true, true }
	var ee *exec.ExitError
	if errors.As(err, &ee) { return false, true }
	return false, false
}

func kernelFindings(root string) ([]SecurityFinding, bool) {
	settings := []struct{ path, want, id, label, fix string }{
		{"/proc/sys/kernel/randomize_va_space", "2", "kernel-aslr", "Address-space randomization is not fully enabled", "Set kernel.randomize_va_space=2."},
		{"/proc/sys/kernel/kptr_restrict", "1", "kernel-kptr", "Kernel pointer exposure is not restricted", "Set kernel.kptr_restrict=1."},
		{"/proc/sys/kernel/dmesg_restrict", "1", "kernel-dmesg", "Kernel log access is not restricted", "Set kernel.dmesg_restrict=1."},
		{"/proc/sys/net/ipv4/tcp_syncookies", "1", "kernel-syncookies", "TCP SYN cookies are disabled", "Set net.ipv4.tcp_syncookies=1."},
		{"/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "kernel-redirects", "IPv4 redirects are accepted", "Set net.ipv4.conf.all.accept_redirects=0."},
		{"/proc/sys/net/ipv4/conf/all/send_redirects", "0", "kernel-send-redirects", "IPv4 redirects are sent", "Set net.ipv4.conf.all.send_redirects=0."},
	}
	findings := []SecurityFinding{}; complete := true
	for _, item := range settings { value, err := readAt(root, item.path); if err != nil { complete=false; continue }; value=strings.TrimSpace(value); good := value==item.want; if item.id=="kernel-kptr" { n,_:=strconv.Atoi(value); good=n>=1 }; if !good { findings=append(findings, SecurityFinding{item.id,"warn",item.label,item.path+" is "+value+" (expected "+item.want+").",item.fix}) } }
	if value, err := readAt(root, "/proc/sys/net/ipv4/conf/all/rp_filter"); err != nil { complete=false } else if strings.TrimSpace(value)!="1" && strings.TrimSpace(value)!="2" { findings=append(findings, SecurityFinding{"kernel-rp-filter","warn","IPv4 source validation is disabled or invalid","net.ipv4.conf.all.rp_filter is "+strings.TrimSpace(value)+".","Set net.ipv4.conf.all.rp_filter=1 or 2."}) }
	if value, err := readAt(root, "/proc/sys/net/ipv4/ip_forward"); err != nil { complete=false } else if strings.TrimSpace(value)=="1" { findings=append(findings, SecurityFinding{"kernel-forwarding","info","IPv4 forwarding is enabled","This can be required for Docker, VPNs or routers.","Review net.ipv4.ip_forward=1 and keep it only if this server routes traffic."}) }
	return findings, complete
}

func binaryIntegrityFinding(binaryPath, checksumPath, envPath string) []SecurityFinding {
	findings := []SecurityFinding{}
	data, err := os.ReadFile(binaryPath)
	if err != nil { findings=append(findings, SecurityFinding{"binary-integrity-unavailable","info","Installed binary hash unavailable","LinuxLens could not read its running executable.","Check that /proc/self/exe is available to the LinuxLens service user."}) } else {
		digest:=sha256.Sum256(data); expectedData, e:=os.ReadFile(checksumPath)
		if e != nil { findings=append(findings, SecurityFinding{"binary-checksum-unavailable","info","Install checksum unavailable","The installer checksum file is missing or unreadable.","Re-run the installer to record the installed binary checksum."}) } else {
			fields:=strings.Fields(string(expectedData)); expected:=""; if len(fields)>0 {expected=fields[0]}
			if expected!=hex.EncodeToString(digest[:]) { findings=append(findings, SecurityFinding{"binary-integrity-mismatch","critical","LinuxLens binary checksum changed","The running binary SHA-256 does not match the checksum recorded during installation.","Reinstall LinuxLens from a verified release and investigate unexpected file changes."}) } else { findings=append(findings, SecurityFinding{"binary-integrity-ok","ok","LinuxLens binary checksum matches","The running binary matches the hash recorded at install time.","Keep release verification enabled during upgrades."}) }
		}
	}
	info, err := os.Stat(envPath)
	if err != nil { findings=append(findings, SecurityFinding{"env-permissions-unavailable","info","Settings file permissions unavailable","LinuxLens could not inspect /etc/linuxlens/linuxlens.env.","Check the installer-managed settings file."}) } else if info.Mode().Perm()&0o004 != 0 { findings=append(findings, SecurityFinding{"env-world-readable","critical","LinuxLens settings are world-readable",fmt.Sprintf("%s has mode %04o.",envPath,info.Mode().Perm()),"Run sudo chown root:linuxlens /etc/linuxlens/linuxlens.env && sudo chmod 0640 /etc/linuxlens/linuxlens.env."}) } else { findings=append(findings, SecurityFinding{"env-permissions-ok","ok","LinuxLens settings are not world-readable","The settings file is not readable by other local users.","Keep the file owned by root:linuxlens with mode 0640."}) }
	return findings
}

func collectSecurity(ctx context.Context, now time.Time, root string, snap Snapshot) (Security, Source) {
	security := Security{Findings: []SecurityFinding{}, CheckedAt: now}
	security.PatchSecurity = snap.Packages.Security
	partial := false
	add := func(items ...SecurityFinding) { security.Findings = append(security.Findings, items...) }
	sshFindings, sshOK := checkSSHConfig(root, snap); add(sshFindings...); if !sshOK { partial=true }
	passwd, pe := readAt(root, "/etc/passwd"); group, ge := readAt(root, "/etc/group")
	known := map[string]bool{}
	if pe == nil && ge == nil {
		accountFindings, users := parseAccounts(passwd, group); add(accountFindings...); for _, u := range users { known[u]=true }
		if f, ok := newAccountFinding(root, users); ok { if f.ID!="" { add(f) } } else { partial=true; add(SecurityFinding{"new-users-unavailable","info","New-account comparison unavailable","LinuxLens could not read or update its account snapshot in StateDirectory.","Check the systemd StateDirectory=linuxlens setting and its service-user ownership."}) }
	} else { partial=true; add(SecurityFinding{"accounts-unavailable","info","Account security checks unavailable","LinuxLens could not read /etc/passwd and /etc/group as the service user.","Check that these standard account files are readable."}) }
	sshSummary, sshRisk := securitySSH(snap.SSH.Events, known, now); security.SSH=sshSummary; add(sshRisk...)
	if !snap.SSH.Available { partial=true; add(SecurityFinding{"ssh-history-unavailable","info","SSH attempt history unavailable","The journal and fallback auth logs could not provide the 24-hour SSH event window.","Check systemd-journal access or the readable auth.log source."}) }
	ports, exposed := portFindings(snap.Listening); security.ExposedPorts=exposed; add(ports...)
	if snap.SSH.Available && len(sshSummary.Offenders)==0 { add(SecurityFinding{"ssh-no-failures","ok","No failed SSH sign-ins were recorded","No failed or rejected SSH events were found in the available 24-hour log window.","Keep SSH access limited to trusted keys and networks."}) }
	if snap.Web.Available {
		security.WebProbing=snap.Web.Probing
		for _, ip := range snap.Web.ByIP { if ip.Errors4xx>=20 && ip.Errors4xx*2>=ip.Requests { add(SecurityFinding{"web-4xx-"+ip.IP,"warn","Client IP generated many web errors",fmt.Sprintf("%s made %d requests, including %d client errors.",ip.IP,ip.Requests,ip.Errors4xx),"Review the web server access log and block the source at your edge firewall if the traffic is unwanted."}) } }
		for _, probe := range snap.Web.Probing { if probe.Requests>0 { add(SecurityFinding{"web-probe-"+probe.IP,"warn","Web requests match scanner or attack patterns",fmt.Sprintf("%s made %d suspicious requests (%s).",probe.IP,probe.Requests,strings.Join(probe.Signals,", ")),"Review the web server logs and block the source if these requests are unwanted."}) } }
	} else { partial=true; add(SecurityFinding{"web-probes-unavailable","info","Web probing checks unavailable","No readable web access log was available for request-pattern checks.","Grant the service read access to the web server access logs and configure LINUXLENS_WEB_LOGS if needed."}) }
	firewallFindings, firewallKnown := checkFirewalls(ctx, root, now); add(firewallFindings...); if !firewallKnown { partial=true }
	if bans, err := commandLines(ctx,"journalctl","-u","fail2ban","--since","24 hours ago","--lines=1000","-o","cat","--no-pager"); err == nil { security.Fail2banBans=recentBans(bans) } else { partial=true; add(SecurityFinding{"fail2ban-history-unavailable","info","Recent fail2ban history unavailable","LinuxLens could not read fail2ban's 24-hour journal window.","Check systemd-journal access and the fail2ban service."}) }
	privilege, privilegeOK := collectPrivilege(ctx)
	security.Privilege=privilege
	if !privilegeOK { partial=true } else { for _, p := range privilege { if p.Failed>0 { add(SecurityFinding{"failed-privilege-"+p.User,"warn","Failed privilege escalation attempts",fmt.Sprintf("%s had %d failed sudo/su attempt(s) in the available journal window.",p.User,p.Failed),"Review the system journal for sudo/su authentication failures; LinuxLens does not display command lines."}) } } }
	kernel, kernelOK := kernelFindings(root); add(kernel...); if !kernelOK { partial=true }
	if snap.Sources["packages"].Status==StatusUnavailable||snap.Sources["packages"].Status==StatusPartial {partial=true;add(SecurityFinding{"package-security-unavailable","info","Package security status unavailable",snap.Sources["packages"].Reason,snap.Sources["packages"].Hint})}
	if snap.Packages.Security > 0 { add(SecurityFinding{"security-updates","warn","Security updates are pending",fmt.Sprintf("The package manager reports %d security update(s).",snap.Packages.Security),"Review and install security updates during your normal maintenance window."}) }
	if _, err := os.Stat(rooted(root,"/var/run/reboot-required")); err == nil { security.RebootRequired=true; packages,_:=readAt(root,"/var/run/reboot-required.pkgs"); security.RebootPackages=nonEmptyLines(packages); add(SecurityFinding{"reboot-required","info","The server is waiting for a reboot",strings.TrimSpace(packages),"Schedule a reboot after checking running services and maintenance requirements."}) }
	security.AutoUpdates=autoUpdateUnits(ctx)
	if len(security.AutoUpdates)==0 { add(SecurityFinding{"auto-updates-off","info","Automatic update service not detected","Neither unattended-upgrades nor dnf-automatic reports an active timer/service.","Review whether automatic security updates fit this server's maintenance policy."}) }
	security.KernelCurrent=snap.Kernel
	security.KernelLatest=latestKernel(root)
	if security.KernelLatest!="" && security.KernelCurrent!="" && security.KernelLatest!=security.KernelCurrent { add(SecurityFinding{"kernel-update","warn","A newer kernel appears installed",fmt.Sprintf("Running %s; newest /boot kernel is %s.",security.KernelCurrent,security.KernelLatest),"Schedule a reboot if the installed kernel update is ready and the service impact is acceptable."}) }
	security.TimeSync=timeSyncStatus(ctx)
	if security.TimeSync=="unsynchronized" { add(SecurityFinding{"time-sync-off","warn","System clock is not synchronized","timedatectl reports NTPSynchronized=no and no active time-sync unit was found.","Enable systemd-timesyncd or chronyd and verify timedatectl status."}) }
	add(binaryIntegrityFinding("/proc/self/exe",rooted(root,"/etc/linuxlens/installed.sha256"),rooted(root,"/etc/linuxlens/linuxlens.env"))...)
	if len(security.Findings)==0 { security.Findings=append(security.Findings,SecurityFinding{"checks-ok","ok","No checklist findings","Available quick checks did not find a listed issue.","This is a quick checklist, not a full security audit."}) }
	sort.SliceStable(security.Findings,func(i,j int)bool{ a,b:=security.Findings[i],security.Findings[j]; rank:=func(s string)int{switch s{case "critical":return 0;case "warn":return 1;case "info":return 2;default:return 3}}; if rank(a.Severity)!=rank(b.Severity){return rank(a.Severity)<rank(b.Severity)};return a.ID<b.ID })
	if partial { return security, Source{Status:StatusPartial,Source:"read-only local security checks",Reason:"One or more checks could not read their source or command output.",Hint:"See individual check details. LinuxLens does not request root access.",CollectedAt:now} }
	return security, ok("read-only local security checks",now)
}

func checkFirewalls(ctx context.Context, root string, now time.Time) ([]SecurityFinding, bool) {
	findings:=[]SecurityFinding{}; active:=false; known:=false
	if text,err:=readAt(root,"/etc/ufw/ufw.conf"); err==nil { known=true; for _,line:=range strings.Split(text,"\n"){if strings.EqualFold(strings.TrimSpace(line),"ENABLED=yes"){active=true}} }
	for _,unit:=range []string{"firewalld","nftables"} { on,ok:=unitActive(ctx,unit); if ok {known=true;active=active||on} }
	if active { findings=append(findings,SecurityFinding{"host-firewall-active","ok","A host firewall appears active","UFW, firewalld or nftables reports enabled.","Keep the active firewall rules reviewed and tested."}) } else if known { findings=append(findings,SecurityFinding{"host-firewall-none","warn","No active host firewall was detected","UFW, firewalld and nftables did not report an enabled firewall.","Enable UFW, firewalld or nftables with rules appropriate for this server."}) } else { findings=append(findings,SecurityFinding{"host-firewall-unknown","info","Host firewall status unavailable","LinuxLens could not inspect UFW or query systemd firewall units.","Check firewall state with sudo ufw status or systemctl status firewalld nftables."}) }
	f2b, f2bok:=unitActive(ctx,"fail2ban"); if f2bok { if f2b { findings=append(findings,SecurityFinding{"fail2ban-active","ok","Fail2ban is active","The fail2ban systemd unit reports active.","Review recent bans and keep the jail configuration current."}) } else {findings=append(findings,SecurityFinding{"fail2ban-inactive","info","Fail2ban is not active","The fail2ban systemd unit is not active or installed.","Consider fail2ban when SSH is exposed and you need automated temporary bans."})} } else { findings=append(findings,SecurityFinding{"fail2ban-unknown","info","Fail2ban status unavailable","systemctl could not query the fail2ban unit.","Check systemctl status fail2ban."}) }
	return findings,known&&f2bok
}

var journalUser = regexp.MustCompile(`sudo:\s+(\S+)\s*:`)
var sudoFailedUser = regexp.MustCompile(`user=(\S+)`)
var suByUser = regexp.MustCompile(`\bby\s+(\S+)\s*$`)

type PrivilegeUse struct { User string `json:"user"`; Sudo int `json:"sudo"`; Su int `json:"su"`; Failed int `json:"failed"` }

func parsePrivilegeLog(lines []string, comm string) []PrivilegeUse {
	byUser:=map[string]*PrivilegeUse{}
	for _,line:=range lines { user:=""; if strings.Contains(comm,"sudo") { if m:=journalUser.FindStringSubmatch(line);len(m)>1 {user=m[1]} else if m:=sudoFailedUser.FindStringSubmatch(line);len(m)>1 {user=m[1]} } else if m:=suByUser.FindStringSubmatch(line);len(m)>1 {user=m[1]}; if user=="" {continue}; v:=byUser[user];if v==nil{v=&PrivilegeUse{User:user};byUser[user]=v};if strings.Contains(comm,"sudo") { if strings.Contains(line,"COMMAND=") { v.Sudo++ } }else{v.Su++}; low:=strings.ToLower(line);if strings.Contains(low,"incorrect password")||strings.Contains(low,"not in sudoers")||strings.Contains(low,"authentication failure"){v.Failed++} }
	out:=[]PrivilegeUse{};for _,v:=range byUser{out=append(out,*v)};sort.Slice(out,func(i,j int)bool{return out[i].User<out[j].User});return out
}

func commandLines(ctx context.Context, name string, args ...string) ([]string,error) { return command(ctx,name,args...) }

func collectPrivilege(ctx context.Context) ([]PrivilegeUse,bool) {
	sudo, sudoErr := commandLines(ctx,"journalctl","--since","24 hours ago","--lines=20000","-o","cat","--no-pager","_COMM=sudo")
	su, suErr := commandLines(ctx,"journalctl","--since","24 hours ago","--lines=20000","-o","cat","--no-pager","_COMM=su")
	byUser:=map[string]*PrivilegeUse{}
	for _,items:=range []struct{lines []string; comm string}{{sudo,"sudo"},{su,"su"}} { for _,v:=range parsePrivilegeLog(items.lines,items.comm) { target:=byUser[v.User];if target==nil{target=&PrivilegeUse{User:v.User};byUser[v.User]=target};target.Sudo+=v.Sudo;target.Su+=v.Su;target.Failed+=v.Failed } }
	out:=[]PrivilegeUse{};for _,v:=range byUser{out=append(out,*v)};sort.Slice(out,func(i,j int)bool{return out[i].User<out[j].User})
	return out,sudoErr==nil&&suErr==nil
}

func recentBans(lines []string) []string {
	set:=map[string]bool{}
	for _,line:=range lines { fields:=strings.Fields(line); for i:=0;i+1<len(fields);i++ { if fields[i]=="Ban" && net.ParseIP(fields[i+1])!=nil {set[fields[i+1]]=true} } }
	out:=[]string{};for ip:=range set{out=append(out,ip)};sort.Strings(out);if len(out)>50{out=out[:50]};return out
}

func nonEmptyLines(text string) []string {
	out:=[]string{};for _,line:=range strings.Split(text,"\n"){line=strings.TrimSpace(line);if line!=""{out=append(out,line)}};return out
}

func autoUpdateUnits(ctx context.Context) []string {
	active:=[]string{}
	for _,unit:=range []string{"unattended-upgrades.service","dnf-automatic.timer","dnf-automatic.service"} { if on,ok:=unitActive(ctx,unit);ok&&on{active=append(active,unit)} }
	return active
}

func latestKernel(root string) string {
	paths,_:=filepath.Glob(rooted(root,"/boot/vmlinuz-*"));versions:=[]string{}
	for _,path:=range paths{versions=append(versions,strings.TrimPrefix(filepath.Base(path),"vmlinuz-"))}
	sort.Slice(versions,func(i,j int)bool{return kernelVersionLess(versions[i],versions[j])})
	if len(versions)==0{return ""};return versions[len(versions)-1]
}

func kernelVersionLess(a,b string) bool {
	parts:=func(s string)[]string{return regexp.MustCompile(`[0-9]+|[^0-9]+`).FindAllString(s,-1)}
	pa,pb:=parts(a),parts(b);for i:=0;i<len(pa)&&i<len(pb);i++ { if pa[i]==pb[i]{continue};na,ea:=strconv.Atoi(pa[i]);nb,eb:=strconv.Atoi(pb[i]);if ea==nil&&eb==nil{return na<nb};return pa[i]<pb[i] };return len(pa)<len(pb)
}

func timeSyncStatus(ctx context.Context) string {
	if lines,err:=commandLines(ctx,"timedatectl","show","--property=NTPSynchronized","--value");err==nil&&len(lines)>0 { if strings.EqualFold(strings.TrimSpace(lines[0]),"yes"){return "synchronized"};if strings.EqualFold(strings.TrimSpace(lines[0]),"no"){return "unsynchronized"} }
	for _,unit:=range []string{"systemd-timesyncd","chronyd","chrony"} {if on,ok:=unitActive(ctx,unit);ok&&on{return "service active"}}
	return "unknown"
}

