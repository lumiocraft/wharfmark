package portscan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func tcp4Row(state uint32, la [4]byte, lp int, ra [4]byte, rp int, pid uint32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:], state)
	copy(b[4:], la[:])
	b[8], b[9] = byte(lp>>8), byte(lp)
	copy(b[12:], ra[:])
	b[16], b[17] = byte(rp>>8), byte(rp)
	binary.LittleEndian.PutUint32(b[20:], pid)
	return b
}

func table(n int, rows ...[]byte) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(n))
	for _, r := range rows {
		b = append(b, r...)
	}
	return b
}

func TestParseTCP4(t *testing.T) {
	buf := table(2,
		tcp4Row(2, [4]byte{0, 0, 0, 0}, 3000, [4]byte{}, 0, 1234),
		tcp4Row(5, [4]byte{127, 0, 0, 1}, 50000, [4]byte{127, 0, 0, 1}, 443, 99))
	s := ParseTCP4(buf)
	if len(s) != 2 || s[0].LocalPort != 3000 || s[0].State != "LISTEN" || s[0].PID != 1234 || s[0].LocalAddr != "0.0.0.0" {
		t.Fatalf("bad first row: %+v", s)
	}
	if s[1].State != "ESTABLISHED" || s[1].RemotePort != 443 || s[1].LocalPort != 50000 {
		t.Fatalf("bad second row: %+v", s[1])
	}
}

func TestParseTruncatedIsSafe(t *testing.T) {
	buf := table(5, tcp4Row(2, [4]byte{}, 80, [4]byte{}, 0, 1))
	if ParseTCP4(buf) != nil || ParseTCP4(nil) != nil || ParseUDP4([]byte{1}) != nil {
		t.Error("a short buffer must give no rows")
	}
}

func TestParseTCP6AndUDP(t *testing.T) {
	r := make([]byte, 56)
	r[15] = 1                 // ::1
	r[20], r[21] = 0x1F, 0x90 // 8080
	binary.LittleEndian.PutUint32(r[48:], 2)
	binary.LittleEndian.PutUint32(r[52:], 777)
	s := ParseTCP6(table(1, r))
	if len(s) != 1 || s[0].LocalAddr != "[::1]" || s[0].LocalPort != 8080 || s[0].PID != 777 || s[0].State != "LISTEN" {
		t.Fatalf("tcp6: %+v", s)
	}
	u := make([]byte, 12)
	u[4], u[5] = 0x00, 0x35 // 53
	binary.LittleEndian.PutUint32(u[8:], 5)
	us := ParseUDP4(table(1, u))
	if len(us) != 1 || us[0].LocalPort != 53 || us[0].Proto != "UDP" || us[0].PID != 5 {
		t.Fatalf("udp4: %+v", us)
	}
	u6 := make([]byte, 28)
	u6[20], u6[21] = 0x14, 0xE9 // 5353
	binary.LittleEndian.PutUint32(u6[24:], 8)
	if x := ParseUDP6(table(1, u6)); len(x) != 1 || x[0].LocalPort != 5353 || x[0].PID != 8 {
		t.Fatalf("udp6: %+v", x)
	}
}

const netshSample = `
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
      1723        1822
      2869        2869
      3000        3099     *

* - Administered port exclusions.
`

func TestParseExcluded(t *testing.T) {
	r := ParseExcluded(netshSample)
	if len(r) != 3 || r[0] != (PortRange{1723, 1822}) || r[2] != (PortRange{3000, 3099}) {
		t.Fatalf("got %+v", r)
	}
	if x, ok := InRange(r, 3050); !ok || x.Start != 3000 {
		t.Error("3050 should be in 3000-3099")
	}
	if _, ok := InRange(r, 3100); ok {
		t.Error("3100 is not reserved")
	}
	if len(ParseExcluded("garbage 1 2 3\nabc def")) != 0 {
		t.Error("garbage must give nothing")
	}
}

func TestParsePorts(t *testing.T) {
	p, err := ParsePorts([]string{"80", "3000-3002"})
	if err != nil || len(p) != 4 || p[3] != 3002 {
		t.Fatalf("%v %v", p, err)
	}
	for _, bad := range []string{"0", "70000", "x", "5-3", "1-9000"} {
		if _, err := ParsePorts([]string{bad}); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestParseArgs(t *testing.T) {
	o, err := ParseArgs([]string{"3000", "--kill", "-y", "--find", "node", "8080-8081"})
	if err != nil || !o.Kill || !o.Yes || o.Find != "node" || len(o.Ports) != 2 {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := ParseArgs([]string{"--nope"}); err == nil {
		t.Error("unknown flag must fail")
	}
	if _, err := ParseArgs([]string{"--find"}); err == nil {
		t.Error("--find without value must fail")
	}
	if _, err := ParseArgs([]string{"--kill"}); err == nil {
		t.Error("--kill without a port must fail")
	}
}

type fake struct {
	socks  []Socket
	procs  map[int]ProcInfo
	excl   []PortRange
	killed []int
	err    error
}

func (f *fake) Sockets() ([]Socket, error)       { return f.socks, f.err }
func (f *fake) Procs() (map[int]ProcInfo, error) { return f.procs, nil }
func (f *fake) Excluded() ([]PortRange, error)   { return f.excl, nil }
func (f *fake) Kill(pid int) error {
	f.killed = append(f.killed, pid)
	var keep []Socket
	for _, s := range f.socks {
		if s.PID != pid {
			keep = append(keep, s)
		}
	}
	f.socks = keep
	return nil
}

func newFake() *fake {
	return &fake{
		socks: []Socket{
			{Proto: "TCP", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 3000, PID: 10},
			{Proto: "TCP", State: "LISTEN", LocalAddr: "[::]", LocalPort: 3000, PID: 10},
			{Proto: "TCP", State: "ESTABLISHED", LocalAddr: "127.0.0.1", LocalPort: 3000, RemotePort: 5000, PID: 10},
			{Proto: "TCP", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 135, PID: 900},
			{Proto: "UDP", LocalAddr: "0.0.0.0", LocalPort: 5353, PID: 11},
			{Proto: "TCP", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 8080, PID: 12},
		},
		procs: map[int]ProcInfo{10: {"node.exe", `C:\nodejs\node.exe`}, 900: {"svchost.exe", ""}, 11: {"chrome.exe", ""}, 12: {"wslrelay.exe", ""}},
		excl:  []PortRange{{4000, 4099}},
	}
}

func run(o Options, f *fake, in string) (int, string, string) {
	var out, er bytes.Buffer
	c := Run(o, f, &out, &er, strings.NewReader(in), -1)
	return c, out.String(), er.String()
}

func TestListListeners(t *testing.T) {
	c, out, _ := run(Options{}, newFake(), "")
	if c != 0 || !strings.Contains(out, "node.exe") || strings.Contains(out, "ESTABLISHED") {
		t.Fatalf("code %d\n%s", c, out)
	}
	if !strings.Contains(out, "5 entries") {
		t.Errorf("expected 5 entries (4 TCP listeners + 1 UDP):\n%s", out)
	}
	_, all, _ := run(Options{All: true}, newFake(), "")
	if !strings.Contains(all, "ESTABLISHED") {
		t.Error("--all must show connections")
	}
}

func TestFind(t *testing.T) {
	_, out, _ := run(Options{Find: "NODE"}, newFake(), "")
	if strings.Contains(out, "chrome") || !strings.Contains(out, "node.exe") {
		t.Errorf("filter wrong:\n%s", out)
	}
}

func TestPortLookupFreeAndReserved(t *testing.T) {
	c, out, _ := run(Options{Ports: []string{"3000"}}, newFake(), "")
	if c != 1 || !strings.Contains(out, `C:\nodejs\node.exe`) {
		t.Fatalf("owned port: %d\n%s", c, out)
	}
	c, out, _ = run(Options{Ports: []string{"9999"}}, newFake(), "")
	if c != 0 || !strings.Contains(out, "free") {
		t.Fatalf("free port: %d\n%s", c, out)
	}
	c, out, _ = run(Options{Ports: []string{"4050"}}, newFake(), "")
	if c != 1 || !strings.Contains(out, "reserved") || !strings.Contains(out, "4000-4099") || !strings.Contains(out, "winnat") {
		t.Fatalf("reserved port: %d\n%s", c, out)
	}
	_, out, _ = run(Options{Ports: []string{"8080"}}, newFake(), "")
	if !strings.Contains(out, "WSL forwards") {
		t.Errorf("wsl hint missing:\n%s", out)
	}
}

func TestKillNeedsConfirmation(t *testing.T) {
	f := newFake()
	c, out, _ := run(Options{Ports: []string{"3000"}, Kill: true}, f, "no\n")
	if len(f.killed) != 0 || c != 1 || !strings.Contains(out, "nothing was ended") {
		t.Fatalf("declined kill must not kill: %v %d\n%s", f.killed, c, out)
	}
	f = newFake()
	c, out, _ = run(Options{Ports: []string{"3000"}, Kill: true}, f, "yes\n")
	if len(f.killed) != 1 || f.killed[0] != 10 || c != 0 || !strings.Contains(out, "now free") {
		t.Fatalf("confirmed kill: %v %d\n%s", f.killed, c, out)
	}
	f = newFake()
	c, _, _ = run(Options{Ports: []string{"3000"}, Kill: true, Yes: true}, f, "")
	if len(f.killed) != 1 || c != 0 {
		t.Fatalf("--yes kill: %v %d", f.killed, c)
	}
}

func TestProtectedAndSelfAreSkipped(t *testing.T) {
	f := newFake()
	c, out, _ := run(Options{Ports: []string{"135"}, Kill: true, Yes: true}, f, "")
	if len(f.killed) != 0 || c != 1 || !strings.Contains(out, "skipped svchost.exe") {
		t.Fatalf("svchost must be protected: %v\n%s", f.killed, out)
	}
	f = newFake()
	run(Options{Ports: []string{"135"}, Kill: true, Yes: true, ForceSystem: true}, f, "")
	if len(f.killed) != 1 {
		t.Error("--force-system should allow it")
	}
	f = newFake()
	var out2, er bytes.Buffer
	Run(Options{Ports: []string{"3000"}, Kill: true, Yes: true}, f, &out2, &er, strings.NewReader(""), 10)
	if len(f.killed) != 0 {
		t.Error("must never kill itself")
	}
}

func TestPlural(t *testing.T) {
	if plural(1, "port", "ports") != "1 port" || plural(2, "port", "ports") != "2 ports" {
		t.Error("plural wrong")
	}
}

func TestExcludedListing(t *testing.T) {
	defer func(o string) { goos = o }(goos)
	goos = "windows"
	c, out, _ := run(Options{Excluded: true}, newFake(), "")
	if c != 0 || !strings.Contains(out, "4000-4099") || !strings.Contains(out, "100 ports") {
		t.Fatalf("%d\n%s", c, out)
	}
}

func TestJSONIsValid(t *testing.T) {
	_, out, _ := run(Options{Ports: []string{"3000", "9999"}, JSON: true}, newFake(), "")
	var v []portResult
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v) != 2 || len(v[0].Owners) != 2 || !v[1].Freed {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestErrors(t *testing.T) {
	f := newFake()
	f.err = errors.New("boom")
	if c, _, e := run(Options{}, f, ""); c != 2 || !strings.Contains(e, "boom") {
		t.Error("table error must give exit 2")
	}
	if c, _, _ := run(Options{Ports: []string{"abc"}}, newFake(), ""); c != 2 {
		t.Error("bad port must give exit 2")
	}
}
