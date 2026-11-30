package portscan

import (
	"strings"
	"testing"
)

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:C350 0100007F:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 100 0 0 10 0
   2: garbage line
`

const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4243 1 0000000000000000 100 0 0 10 0
`

func TestParseProcNetTCP4(t *testing.T) {
	s := ParseProcNet(procTCP, "TCP")
	if len(s) != 2 {
		t.Fatalf("want 2 rows, got %d: %+v", len(s), s)
	}
	if s[0].LocalAddr != "0.0.0.0" || s[0].LocalPort != 3000 || s[0].State != "LISTEN" || s[0].Inode != 12345 {
		t.Errorf("bad listener row: %+v", s[0])
	}
	if s[1].LocalAddr != "127.0.0.1" || s[1].LocalPort != 50000 || s[1].State != "ESTABLISHED" || s[1].RemotePort != 443 || s[1].RemoteAddr != "127.0.0.1" {
		t.Errorf("bad connection row: %+v", s[1])
	}
}

func TestParseProcNetTCP6(t *testing.T) {
	s := ParseProcNet(procTCP6, "TCP")
	if len(s) != 2 || s[0].LocalAddr != "[::1]" || s[0].LocalPort != 8080 || s[1].LocalAddr != "[::]" || s[1].LocalPort != 3000 {
		t.Fatalf("bad rows: %+v", s)
	}
}

func TestParseProcNetUDPHasNoState(t *testing.T) {
	udp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  5: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   100        0 999 2 0000000000000000 0\n"
	s := ParseProcNet(udp, "UDP")
	if len(s) != 1 || s[0].LocalPort != 5353 || s[0].State != "" || s[0].Proto != "UDP" || s[0].Inode != 999 {
		t.Fatalf("bad udp row: %+v", s)
	}
}

func TestParseProcNetIsSafe(t *testing.T) {
	for _, in := range []string{"", "header only\n", "h\n 0: ZZ:ZZ 00:00 0A 0 0 0 0 0 0 1\n", "h\n 0: 0100007F:FFFFF 0100007F:0 0A a b c d e f 1\n"} {
		if s := ParseProcNet(in, "TCP"); len(s) != 0 {
			t.Errorf("bad input %q must give no rows, got %+v", in, s)
		}
	}
}

const lsofOut = `p512
cnode
f21
PTCP
n*:3000
TST=LISTEN
TQR=0
f22
PTCP
n127.0.0.1:50000->127.0.0.1:443
TST=ESTABLISHED
p77
cControlCenter
f9
PTCP
n*:5000
TST=LISTEN
f10
PUDP
n*:5353
p90
cvite
f13
PTCP
n[::1]:5173
TST=LISTEN
`

func TestParseLsof(t *testing.T) {
	s, procs := ParseLsof(lsofOut)
	if len(s) != 5 {
		t.Fatalf("want 5 sockets, got %d: %+v", len(s), s)
	}
	if s[0].PID != 512 || s[0].LocalPort != 3000 || s[0].LocalAddr != "*" || s[0].State != "LISTEN" || s[0].Proto != "TCP" {
		t.Errorf("bad first: %+v", s[0])
	}
	if s[1].State != "ESTABLISHED" || s[1].RemotePort != 443 || s[1].LocalPort != 50000 {
		t.Errorf("bad connection: %+v", s[1])
	}
	if s[3].Proto != "UDP" || s[3].LocalPort != 5353 || s[3].PID != 77 {
		t.Errorf("bad udp: %+v", s[3])
	}
	if s[4].LocalAddr != "[::1]" || s[4].LocalPort != 5173 || procs[90].Name != "vite" || procs[77].Name != "ControlCenter" {
		t.Errorf("bad ipv6 or names: %+v %+v", s[4], procs)
	}
	if s2, _ := ParseLsof(""); len(s2) != 0 {
		t.Error("empty output must give no sockets")
	}
}

func TestParseProcStat(t *testing.T) {
	for in, want := range map[string]string{
		"123 (node) S 1 2 3":       "S",
		"456 (my (weird) app) Z 1": "Z",
	} {
		got, err := ParseProcStat(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := ParseProcStat("garbage"); err == nil {
		t.Error("garbage must be an error")
	}
}

func withOS(t *testing.T, name string) {
	old := goos
	goos = name
	t.Cleanup(func() { goos = old })
}

func TestProtectedOnUnix(t *testing.T) {
	withOS(t, "linux")
	if !Protected(1, "init") || !Protected(500, "systemd") || !Protected(2, "launchd") {
		t.Error("init, systemd and launchd must be protected")
	}
	if Protected(4, "node") || Protected(2000, "python3") {
		t.Error("PID 4 is a normal process on Linux; ordinary programs are not protected")
	}
	withOS(t, "windows")
	if !Protected(4, "x") {
		t.Error("PID 4 is the Windows kernel")
	}
}

func TestUnixHintsAndHiddenOwner(t *testing.T) {
	withOS(t, "darwin")
	f := &fake{
		socks: []Socket{
			{Proto: "TCP", State: "LISTEN", LocalAddr: "*", LocalPort: 5000, PID: 77},
			{Proto: "TCP", State: "LISTEN", LocalAddr: "*", LocalPort: 22, PID: 0},
		},
		procs: map[int]ProcInfo{77: {"ControlCenter", ""}},
	}
	_, out, _ := run(Options{Ports: []string{"5000"}}, f, "")
	if !strings.Contains(out, "AirPlay Receiver") {
		t.Errorf("port 5000 on macOS must mention AirPlay:\n%s", out)
	}
	_, out, _ = run(Options{Ports: []string{"22"}}, f, "")
	if !strings.Contains(out, "sudo") || !strings.Contains(out, "hidden") {
		t.Errorf("an owner the user cannot see must point to sudo:\n%s", out)
	}
}

func TestExcludedMessageOffWindows(t *testing.T) {
	withOS(t, "linux")
	c, out, _ := run(Options{Excluded: true}, newFake(), "")
	if c != 0 || !strings.Contains(out, "Windows feature") {
		t.Errorf("%d\n%s", c, out)
	}
}
