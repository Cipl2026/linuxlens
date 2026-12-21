package monitor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSSHConfigFirstValueAndMatch(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"etc/ssh/sshd_config", "etc/ssh/sshd_config.d/10-security.conf"} {
		data, err := os.ReadFile(filepath.Join("testdata", "sshd", strings.TrimPrefix(name, "etc/ssh/")))
		if err != nil { t.Fatal(err) }
		path := filepath.Join(root, name); if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { t.Fatal(err) }; if err := os.WriteFile(path, data, 0o644); err != nil { t.Fatal(err) }
	}
	cases := []struct{ key, want string }{{"passwordauthentication", "yes"}, {"permitrootlogin", "yes"}, {"maxauthtries", "8"}, {"x11forwarding", "no"}}
	values, match, err := parseSSHConfig(root, "/etc/ssh/sshd_config")
	if err != nil { t.Fatal(err) }
	if !match { t.Fatal("Match block was not recorded") }
	for _, tc := range cases { if values[tc.key] != tc.want { t.Errorf("%s=%q want %q", tc.key, values[tc.key], tc.want) } }
}

func TestPortFindings(t *testing.T) {
	cases := []struct{ name string; port ListenPort; want int }{
		{"public database", ListenPort{Port:5432,Address:"0.0.0.0",Exposure:"all",Service:"PostgreSQL"}, 1},
		{"localhost database", ListenPort{Port:5432,Address:"127.0.0.1",Exposure:"local",Service:"PostgreSQL"}, 0},
		{"private specific address", ListenPort{Port:5432,Address:"100.98.165.19",Exposure:"specific",Service:"PostgreSQL"}, 0},
		{"ordinary web", ListenPort{Port:443,Address:"0.0.0.0",Exposure:"all",Service:"HTTPS"}, 0},
	}
	for _,tc:=range cases {t.Run(tc.name,func(t *testing.T){findings,_:=portFindings([]ListenPort{tc.port});if len(findings)!=tc.want{t.Fatalf("got %d findings, want %d",len(findings),tc.want)}})}
}

func TestParseAccounts(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nbackup:x:34:34:backup:/var/backups:/bin/bash\nops:x:1001:1001:Ops:/home/ops:/bin/bash\notherroot:x:0:0:Root:/root:/bin/bash\n"
	group := "sudo:x:27:ops\nwheel:x:10:backup\nadmin:x:11:\n"
	findings, users := parseAccounts(passwd, group)
	if len(users)!=4 {t.Fatalf("users=%v",users)}
	joined:="";for _,f:=range findings{joined+=f.ID+" "}
	for _,id:=range []string{"uid0-otherroot","system-login-backup","privileged-group-sudo","privileged-group-wheel"}{if !strings.Contains(joined,id){t.Errorf("missing finding %s: %s",id,joined)}}
}

func TestSecuritySSH(t *testing.T) {
	now:=time.Date(2026,12,12,12,0,0,0,time.UTC)
	events:=[]SSHEvent{
		{Time:"2026-12-12 11:10:00",Result:"successful",User:"ops",IP:"198.51.100.2"},
		{Time:"2026-12-12 10:10:00",Result:"failed",User:"ops",IP:"198.51.100.2"},
		{Time:"2026-12-12 09:10:00",Result:"probe",User:"baduser",IP:"203.0.113.8",Detail:"Unknown username"},
	}
	got, findings:=securitySSH(events,map[string]bool{"ops":true},now)
	if got.DistinctIPs!=2 || len(got.FailedThenSucceeded)!=1 || got.FailedThenSucceeded[0]!="198.51.100.2" {t.Fatalf("unexpected SSH summary: %+v",got)}
	if len(got.Hourly)!=3 || got.Offenders[0].Users[0]!="ops" {t.Fatalf("unexpected hourly/offender data: %+v",got)}
	if len(findings)!=2 || findings[0].ID!="ssh-invalid-user-baduser" || findings[1].ID!="ssh-failed-then-success" {t.Fatalf("unexpected SSH findings: %+v",findings)}
}

func TestPrivilegeLogAggregatesWithoutCommands(t *testing.T) {
	lines:=[]string{"sudo: alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=cat /secret", "sudo: alice : 1 incorrect password attempt ; TTY=pts/0 ; USER=root", "pam_unix(sudo:auth): authentication failure; user=bob"}
	got:=parsePrivilegeLog(lines,"sudo")
	if len(got)!=2 || got[0].User!="alice" || got[0].Sudo!=1 || got[0].Failed!=1 || got[1].User!="bob" || got[1].Sudo!=0 || got[1].Failed!=1 {t.Fatalf("unexpected privilege aggregate: %+v",got)}
}

func TestKernelFindingsFixture(t *testing.T) {
	root:=t.TempDir()
	values:=map[string]string{
		"proc/sys/kernel/randomize_va_space":"2","proc/sys/kernel/kptr_restrict":"1","proc/sys/kernel/dmesg_restrict":"1","proc/sys/net/ipv4/tcp_syncookies":"1","proc/sys/net/ipv4/conf/all/accept_redirects":"0","proc/sys/net/ipv4/conf/all/send_redirects":"0","proc/sys/net/ipv4/conf/all/rp_filter":"1","proc/sys/net/ipv4/ip_forward":"1",
	}
	for path,value:=range values{full:=filepath.Join(root,path);if err:=os.MkdirAll(filepath.Dir(full),0o755);err!=nil{t.Fatal(err)};if err:=os.WriteFile(full,[]byte(value),0o644);err!=nil{t.Fatal(err)}}
	findings,ok:=kernelFindings(root);if !ok{t.Fatal("complete fixture reported unavailable")};if len(findings)!=1||findings[0].ID!="kernel-forwarding"{t.Fatalf("findings=%+v",findings)}
	_ = context.Background()
}

func TestNewAccountFinding(t *testing.T) {
	root:=t.TempDir(); users:=[]string{"root","ops"}
	if f,ok:=newAccountFinding(root,users);!ok||f.ID!=""{t.Fatalf("first snapshot: %+v %v",f,ok)}
	users=append(users,"deploy")
	f,ok:=newAccountFinding(root,users);if !ok||f.ID!="new-login-accounts"||!strings.Contains(f.Detail,"deploy"){t.Fatalf("new account: %+v %v",f,ok)}
}

func TestRecentBans(t *testing.T) {
	got:=recentBans([]string{"Ban 198.51.100.2","Unban 198.51.100.3","Ban 198.51.100.2","Ban not-an-ip"})
	if len(got)!=1||got[0]!="198.51.100.2"{t.Fatalf("bans=%v",got)}
}

func TestCollectSecurityDegrades(t *testing.T) {
	ctx,cancel:=context.WithTimeout(context.Background(),time.Millisecond);defer cancel()
	security,src:=collectSecurity(ctx,time.Now(),t.TempDir(),Snapshot{})
	if security.Findings==nil||src.Status==""{t.Fatalf("missing degraded result: %+v %+v",security,src)}
}
