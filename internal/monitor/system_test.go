package monitor

import (
	"testing"
)

const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:0016 0A0200C0:CB66 01 00000000:00000000 02:000A7C3F 00000000     0        0 3 4 0000000000000000 20 4 30 10 -1
   3: 0F02000A:C5B2 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0000000000000000 20 4 30 10 -1
   4: 0100007F:18EB 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 20 4 30 10 -1
`

func TestSummarizeTCP(t *testing.T) {
	listening, peers, total := summarizeTCP(parseProcNetTCP(procNetTCP))
	if len(listening) != 2 || listening[0].Port != 22 || listening[0].Exposure != "all" || listening[1].Port != 6379 || listening[1].Exposure != "local" {
		t.Errorf("listening = %+v", listening)
	}
	if total != 2 {
		t.Fatalf("peers = %d (%+v), want 2 (loopback excluded)", total, peers)
	}
	byIP := map[string]Peer{}
	for _, p := range peers {
		byIP[p.IP] = p
	}
	if p := byIP["192.0.2.10"]; p.Direction != "inbound" || p.Services[0] != "Inbound: SSH" {
		t.Errorf("ssh client = %+v", p)
	}
	if p := byIP["1.1.1.1"]; p.Direction != "outbound" || p.Services[0] != "Outbound: HTTPS" {
		t.Errorf("outbound = %+v", p)
	}
}

func TestDecodeIPv6(t *testing.T) {
	if decodeIP("0000000000000000FFFF00000102000C0") != nil {
		t.Error("odd-length input accepted")
	}
	// ::ffff:192.0.2.1 as stored in /proc/net/tcp6
	if got := decodeIP("0000000000000000FFFF0000010200C0"); got.String() != "192.0.2.1" {
		t.Errorf("got %v", got)
	}
}

func TestTTYName(t *testing.T) {
	cases := map[int64]string{0: "", 34816: "pts/0", 34819: "pts/3", 1025: "tty1", 1088: "ttyS0", 0x8800 + 1<<20: "pts/256"}
	for nr, want := range cases {
		if got := ttyName(nr); got != want {
			t.Errorf("ttyName(%d) = %q, want %q", nr, got, want)
		}
	}
}

func TestParseStat(t *testing.T) {
	state, tty, start, ok := parseStat("1234 (my (odd) name) S 1 1234 1234 34816 1234 4194560 100 0 0 0 1 2 0 0 20 0 1 0 5000 1000 100")
	if !ok || state != "S" || tty != "pts/0" || start != 50 {
		t.Errorf("got %q %q %v %v", state, tty, start, ok)
	}
}

func TestDiskCandidates(t *testing.T) {
	mounts := `/dev/sda1 / ext4 rw,relatime 0 0
/dev/sda1 /tmp ext4 rw,relatime 0 0
/dev/loop3 /snap/core/1 squashfs ro,nodev 0 0
/dev/nvme0n1p2 /home btrfs rw,subvol=/home 0 0
/dev/nvme0n1p2 /var btrfs rw,subvol=/var 0 0
tmpfs /run tmpfs rw 0 0
rpool/data /data zfs rw,xattr 0 0
/dev/sr0 /media/cdrom iso9660 ro 0 0
/dev/sdb1 /mnt/my\040disk ext4 rw 0 0`
	got := diskCandidates(mounts)
	want := []string{"/", "/home", "/data", "/mnt/my disk"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want mounts %v", got, want)
	}
	for i, w := range want {
		if got[i][1] != w {
			t.Errorf("mount %d = %s, want %s", i, got[i][1], w)
		}
	}
}

func TestParseMeminfoFallback(t *testing.T) {
	m := parseMeminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB")
	if m.Total != 1000*1024 || m.Available != 300*1024 {
		t.Errorf("got %+v", m)
	}
}

func TestParseWhoAndLoginctl(t *testing.T) {
	s := parseWho([]string{"deploy   pts/0        2026-12-15 08:00   .          1842 (192.0.2.10)", "root tty1 2026-12-15 07:00 old 900"})
	if len(s) != 2 || s[0].Source != "192.0.2.10" || s[0].Idle != "Under 1 min" || s[1].Idle != "Over 24 hours" || s[1].Source != "" {
		t.Errorf("who: %+v", s)
	}
	sess, ok := parseLoginctlShow([]string{"Name=ops", "TTY=pts/1", "RemoteHost=198.51.100.24", "Timestamp=Tue 2026-12-15 08:00:00 UTC", "Leader=2413", "Class=user", "State=active"})
	if !ok || sess.User != "ops" || sess.Terminal != "pts/1" || sess.Source != "198.51.100.24" {
		t.Errorf("loginctl: %+v %v", sess, ok)
	}
	if _, ok := parseLoginctlShow([]string{"Name=gdm", "Class=greeter"}); ok {
		t.Error("greeter session accepted")
	}
}

func TestClassifyService(t *testing.T) {
	if f := classifyService("● ssh.service loaded failed failed OpenBSD Secure Shell server"); f.Name != "ssh.service" || f.Severity != "critical" {
		t.Errorf("got %+v", f)
	}
	if f := classifyService("fwupd-refresh.service loaded failed failed Refresh fwupd metadata"); f.Severity != "info" {
		t.Errorf("got %+v", f)
	}
}
