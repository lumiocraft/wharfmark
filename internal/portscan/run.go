package portscan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"runtime"

	"sort"
	"strings"
)

// goos is the operating system the report is written for. Tests change it.
var goos = runtime.GOOS

// Backend is what each operating system provides.
type Backend interface {
	Sockets() ([]Socket, error)
	Procs() (map[int]ProcInfo, error)
	Kill(pid int) error
	Excluded() ([]PortRange, error)
}

// Options are the parsed command line.
type Options struct {
	Ports                                       []string
	All, Kill, Yes, JSON, ForceSystem, Excluded bool
	Find                                        string
	SelfTest, Demo, Version, Help               bool
	HoldPort                                    bool
}

// ParseArgs reads the command line. Flags and ports can be mixed.
func ParseArgs(args []string) (Options, error) {
	var o Options
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--all":
			o.All = true
		case "--kill", "--free":
			o.Kill = true
		case "--yes", "-y":
			o.Yes = true
		case "--json":
			o.JSON = true
		case "--force-system":
			o.ForceSystem = true
		case "--excluded":
			o.Excluded = true
		case "--selftest":
			o.SelfTest = true
		case "--demo":
			o.Demo = true
		case "--version":
			o.Version = true
		case "--help", "-h", "/?":
			o.Help = true
		case "--hold-port":
			o.HoldPort = true
		case "--find":
			if i+1 >= len(args) {
				return o, fmt.Errorf("--find needs a program name")
			}
			i++
			o.Find = args[i]
		default:
			if strings.HasPrefix(a, "--") {
				return o, fmt.Errorf("unknown option %s", a)
			}
			o.Ports = append(o.Ports, a)
		}
	}
	if o.Kill && len(o.Ports) == 0 {
		return o, fmt.Errorf("--kill needs a port, for example: wharfmark --kill 3000")
	}
	return o, nil
}

// Usage is the help text.
const Usage = `wharfmark: what is using this port? Windows, Linux and macOS.

usage: wharfmark [options] [port or range ...]

  (no ports)     list everything that is listening
  3000           who has port 3000? On Windows it also tells you when nothing
                 listens but Windows reserved the port (Hyper-V, WSL, Docker)
  3000-3010      the same for a range
  --find NAME    only show programs whose name contains NAME
  --all          include open connections, not only listeners
  --excluded     show the port ranges Windows reserved (Windows only)
  --kill         end the program that owns the given port(s); asks first.
                 Linux and macOS: SIGTERM first, SIGKILL after 3 seconds
  --yes, -y      do not ask before --kill
  --force-system also allow ending system processes and services (dangerous)
  --json         print the result as JSON

exit code: 0 ok, 1 a port is still taken or reserved, 2 error
`

var protectedNames = map[string]bool{
	"systemd": true, "init": true, "launchd": true, "kernel_task": true, "systemd-resolve": true, "systemd-resolved": true,
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "lsass.exe": true, "svchost.exe": true,
	"dwm.exe": true, "fontdrvhost.exe": true, "lsaiso.exe": true,
}

// Protected says if ending the process could break Windows.
func Protected(pid int, name string) bool {
	low := pid <= 1
	if goos == "windows" {
		low = pid <= 4
	}
	return low || protectedNames[strings.ToLower(name)]
}

// hint names programs that people often do not expect to hold a port.
func hint(name string) string {
	switch strings.ToLower(name) {
	case "wslrelay.exe", "wslhost.exe":
		return "WSL forwards a Linux port here"
	case "com.docker.backend.exe", "vpnkit.exe", "docker desktop backend.exe", "docker-proxy", "com.docker.backend", "com.docker.vpnkit", "vpnkit-bridge":
		return "Docker publishes a container port here (stop the container instead of killing this)"
	case "controlce", "controlcenter":
		return "macOS AirPlay Receiver uses ports 5000 and 7000 (System Settings, General, AirDrop & Handoff, turn AirPlay Receiver off)"
	case "systemd-resolve", "systemd-resolved":
		return "the systemd DNS stub resolver (port 53)"
	case "avahi-daemon":
		return "Avahi (mDNS discovery)"
	case "cupsd":
		return "the CUPS print service"
	case "svchost.exe":
		return "a Windows service (check the port in Resource Monitor before you stop anything)"
	case "system":
		return "the Windows kernel (http.sys: IIS, a Windows service, or Remote Management)"
	}
	return ""
}

// Entry is one line of output: a socket and its process.
type Entry struct {
	Socket
	Name string `json:"process"`
	Exe  string `json:"exe,omitempty"`
}

type portResult struct {
	Port     int        `json:"port"`
	Owners   []Entry    `json:"owners"`
	Reserved *PortRange `json:"reserved_by_windows,omitempty"`
	Freed    bool       `json:"free_now"`
}

func addrText(s Socket) string { return fmt.Sprintf("%s:%d", s.LocalAddr, s.LocalPort) }

func wanted(s Socket, o Options) bool {
	if o.All {
		return true
	}
	return s.Proto == "UDP" || s.State == "LISTEN"
}

// Table formats entries as aligned columns.
func Table(es []Entry, indent string, withState bool) string {
	type row struct{ proto, addr, state, pid, name, exe string }
	var rs []row
	w := [5]int{len("PROTO"), len("LOCAL"), len("STATE"), len("PID"), len("PROCESS")}
	for _, e := range es {
		st := e.State
		if e.Proto == "UDP" {
			st = "-"
		}
		r := row{e.Proto, addrText(e.Socket), st, fmt.Sprint(e.PID), e.Name, e.Exe}
		rs = append(rs, r)
		for i, v := range []string{r.proto, r.addr, r.state, r.pid, r.name} {
			if len(v) > w[i] {
				w[i] = len(v)
			}
		}
	}
	var b strings.Builder
	line := func(a, c, d, e, f, g string) {
		if withState {
			fmt.Fprintf(&b, "%s%-*s  %-*s  %-*s  %-*s  %-*s  %s\n", indent, w[0], a, w[1], c, w[2], d, w[3], e, w[4], f, g)
		} else {
			fmt.Fprintf(&b, "%s%-*s  %-*s  %-*s  %-*s  %s\n", indent, w[0], a, w[1], c, w[3], e, w[4], f, g)
		}
	}
	line("PROTO", "LOCAL", "STATE", "PID", "PROCESS", "PROGRAM")
	for _, r := range rs {
		line(r.proto, r.addr, r.state, r.pid, r.name, r.exe)
	}
	return b.String()
}

func entries(socks []Socket, procs map[int]ProcInfo) []Entry {
	var out []Entry
	for _, s := range socks {
		p := procs[s.PID]
		name := p.Name
		if name == "" {
			name = "(unknown)"
			if s.PID == 0 {
				name = "(none)"
				if goos != "windows" {
					name = "(hidden: need sudo)"
				}
			}
		}
		out = append(out, Entry{Socket: s, Name: name, Exe: p.Exe})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].LocalPort != out[j].LocalPort {
			return out[i].LocalPort < out[j].LocalPort
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].LocalAddr < out[j].LocalAddr
	})
	return out
}

func confirm(out io.Writer, rd *bufio.Reader, q string) bool {
	fmt.Fprint(out, q)
	line, _ := rd.ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

// Run does the work and returns the exit code.
func Run(o Options, be Backend, out, errw io.Writer, in io.Reader, self int) int {
	socks, err := be.Sockets()
	if err != nil {
		fmt.Fprintln(errw, "could not read the connection tables:", err)
		return 2
	}
	procs, _ := be.Procs()
	rd := bufio.NewReader(in)
	var excl []PortRange
	if len(o.Ports) > 0 || o.Excluded {
		excl, _ = be.Excluded()
	}
	if o.Excluded && len(o.Ports) == 0 {
		if o.JSON {
			b, _ := json.MarshalIndent(excl, "", "  ")
			fmt.Fprintln(out, string(b))
			return 0
		}
		if goos != "windows" {
			fmt.Fprintln(out, "Reserved port ranges are a Windows feature. Nothing to show on this system.")
			return 0
		}
		if len(excl) == 0 {
			fmt.Fprintln(out, "Windows has not reserved any TCP port ranges right now.")
			return 0
		}
		fmt.Fprintln(out, "TCP port ranges Windows reserved (a program cannot listen inside them):")
		for _, r := range excl {
			fmt.Fprintf(out, "  %d-%d  (%s)\n", r.Start, r.End, plural(r.End-r.Start+1, "port", "ports"))
		}
		return 0
	}
	all := entries(socks, procs)
	filter := func(e Entry) bool {
		return o.Find == "" || strings.Contains(strings.ToLower(e.Name), strings.ToLower(o.Find))
	}
	if len(o.Ports) == 0 {
		var es []Entry
		for _, e := range all {
			if wanted(e.Socket, o) && filter(e) {
				es = append(es, e)
			}
		}
		if o.JSON {
			b, _ := json.MarshalIndent(es, "", "  ")
			fmt.Fprintln(out, string(b))
			return 0
		}
		if len(es) == 0 {
			fmt.Fprintln(out, "nothing matches")
			return 0
		}
		fmt.Fprint(out, Table(es, "", o.All))
		fmt.Fprintf(out, "\n%s\n", plural(len(es), "entry", "entries"))
		return 0
	}
	ports, err := ParsePorts(o.Ports)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	code := 0
	var results []portResult
	for _, p := range ports {
		var es []Entry
		for _, e := range all {
			if e.LocalPort == p && wanted(e.Socket, o) && filter(e) {
				es = append(es, e)
			}
		}
		res := portResult{Port: p, Owners: es}
		if r, ok := InRange(excl, p); ok && len(es) == 0 {
			rr := r
			res.Reserved = &rr
		}
		if !o.JSON {
			fmt.Fprintf(out, "port %d\n", p)
			switch {
			case len(es) > 0:
				fmt.Fprint(out, Table(es, "  ", o.All))
				for _, e := range es {
					if e.PID == 0 && goos != "windows" {
						fmt.Fprintln(out, "  the owner is hidden from this user: run it again with sudo to see which program it is")
						break
					}
				}
				seen := map[string]bool{}
				for _, e := range es {
					if h := hint(e.Name); h != "" && !seen[e.Name] {
						seen[e.Name] = true
						fmt.Fprintf(out, "  %s: %s\n", e.Name, h)
					}
				}
			case res.Reserved != nil:
				fmt.Fprintf(out, "  nothing is listening, but Windows has reserved ports %d-%d for itself.\n", res.Reserved.Start, res.Reserved.End)
				fmt.Fprintln(out, "  Programs get \"address already in use\" or \"permission denied\" here (often after Hyper-V, WSL or Docker starts).")
				fmt.Fprintln(out, "  Use a port outside that range, or as an administrator: net stop winnat, start your program, net start winnat.")
			default:
				fmt.Fprintln(out, "  free: nothing is listening on it")
			}
		}
		if len(es) > 0 && o.Kill {
			es = kill(o, be, es, out, errw, rd, self)
			res.Owners = es
		}
		res.Freed = len(es) == 0 && res.Reserved == nil
		if !res.Freed {
			code = 1
		}
		results = append(results, res)
		if !o.JSON {
			fmt.Fprintln(out)
		}
	}
	if o.JSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Fprintln(out, string(b))
	}
	return code
}

func kill(o Options, be Backend, es []Entry, out, errw io.Writer, rd *bufio.Reader, self int) []Entry {
	pids := map[int]string{}
	var order []int
	for _, e := range es {
		if _, ok := pids[e.PID]; ok {
			continue
		}
		switch {
		case e.PID == self:
		case Protected(e.PID, e.Name) && !o.ForceSystem:
			if !o.JSON {
				fmt.Fprintf(out, "  skipped %s (%d): system process, use --force-system to override\n", e.Name, e.PID)
			}
		default:
			pids[e.PID] = e.Name
			order = append(order, e.PID)
		}
	}
	if len(order) == 0 {
		return es
	}
	if !o.Yes && !confirm(out, rd, fmt.Sprintf("  End %d process(es) now? Unsaved work in them is lost. Type yes: ", len(order))) {
		fmt.Fprintln(out, "  nothing was ended")
		return es
	}
	for _, pid := range order {
		if err := be.Kill(pid); err != nil {
			fmt.Fprintf(errw, "  could not end %s (%d): %v\n", pids[pid], pid, err)
		} else if !o.JSON {
			fmt.Fprintf(out, "  ended %s (%d)\n", pids[pid], pid)
		}
	}
	socks, err := be.Sockets()
	if err != nil {
		return es
	}
	procs, _ := be.Procs()
	var left []Entry
	for _, e := range entries(socks, procs) {
		for _, old := range es {
			if e.LocalPort == old.LocalPort && e.Proto == old.Proto && wanted(e.Socket, o) {
				left = append(left, e)
				break
			}
		}
	}
	if len(left) == 0 && !o.JSON {
		fmt.Fprintln(out, "  now free")
	}
	return left
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
