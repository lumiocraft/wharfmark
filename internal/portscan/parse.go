// Package portscan is the portable part of lumio-ports: reading the Windows
// socket tables, the netsh reserved-port list, the report text, the safety
// rules and the whole command flow. The Windows calls sit behind Backend, so
// all of this is unit tested on any OS.
package portscan

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Socket is one row from the Windows connection tables.
type Socket struct {
	Proto      string `json:"proto"` // TCP or UDP
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"`
	PID        int    `json:"pid"`
}

// ProcInfo is what we know about a process.
type ProcInfo struct {
	Name string `json:"name"`
	Exe  string `json:"exe,omitempty"`
}

// PortRange is a block of ports Windows keeps for itself.
type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// StateName names a TCP state number from the Windows tables.
func StateName(s uint32) string {
	names := []string{"", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
		"CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("STATE_%d", s)
}

// port reads a port that Windows stores in network byte order in the low two
// bytes of a 32-bit field.
func port(b []byte) int { return int(b[0])<<8 | int(b[1]) }

func ip4(b []byte) string { return net.IP(b[:4]).String() }
func ip6(b []byte) string { return "[" + net.IP(b[:16]).String() + "]" }

func rows(buf []byte, size int) ([][]byte, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if n < 0 || 4+n*size > len(buf) {
		return nil, false
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = buf[4+i*size : 4+(i+1)*size]
	}
	return out, true
}

// ParseTCP4 reads a MIB_TCPTABLE_OWNER_PID buffer.
func ParseTCP4(buf []byte) []Socket {
	rs, ok := rows(buf, 24)
	if !ok {
		return nil
	}
	var out []Socket
	for _, r := range rs {
		out = append(out, Socket{Proto: "TCP", State: StateName(binary.LittleEndian.Uint32(r[0:])),
			LocalAddr: ip4(r[4:]), LocalPort: port(r[8:]), RemoteAddr: ip4(r[12:]), RemotePort: port(r[16:]),
			PID: int(binary.LittleEndian.Uint32(r[20:]))})
	}
	return out
}

// ParseTCP6 reads a MIB_TCP6TABLE_OWNER_PID buffer.
func ParseTCP6(buf []byte) []Socket {
	rs, ok := rows(buf, 56)
	if !ok {
		return nil
	}
	var out []Socket
	for _, r := range rs {
		out = append(out, Socket{Proto: "TCP", State: StateName(binary.LittleEndian.Uint32(r[48:])),
			LocalAddr: ip6(r[0:]), LocalPort: port(r[20:]), RemoteAddr: ip6(r[24:]), RemotePort: port(r[44:]),
			PID: int(binary.LittleEndian.Uint32(r[52:]))})
	}
	return out
}

// ParseUDP4 reads a MIB_UDPTABLE_OWNER_PID buffer.
func ParseUDP4(buf []byte) []Socket {
	rs, ok := rows(buf, 12)
	if !ok {
		return nil
	}
	var out []Socket
	for _, r := range rs {
		out = append(out, Socket{Proto: "UDP", LocalAddr: ip4(r[0:]), LocalPort: port(r[4:]), PID: int(binary.LittleEndian.Uint32(r[8:]))})
	}
	return out
}

// ParseUDP6 reads a MIB_UDP6TABLE_OWNER_PID buffer.
func ParseUDP6(buf []byte) []Socket {
	rs, ok := rows(buf, 28)
	if !ok {
		return nil
	}
	var out []Socket
	for _, r := range rs {
		out = append(out, Socket{Proto: "UDP", LocalAddr: ip6(r[0:]), LocalPort: port(r[20:]), PID: int(binary.LittleEndian.Uint32(r[24:]))})
	}
	return out
}

// ParseExcluded reads the output of
// "netsh int ipv4 show excludedportrange protocol=tcp".
func ParseExcluded(text string) []PortRange {
	var out []PortRange
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.ReplaceAll(line, "*", " "))
		if len(f) != 2 {
			continue
		}
		a, e1 := strconv.Atoi(f[0])
		b, e2 := strconv.Atoi(f[1])
		if e1 == nil && e2 == nil && a > 0 && b >= a && b <= 65535 {
			out = append(out, PortRange{a, b})
		}
	}
	return out
}

// InRange finds the reserved block that contains p.
func InRange(rs []PortRange, p int) (PortRange, bool) {
	for _, r := range rs {
		if p >= r.Start && p <= r.End {
			return r, true
		}
	}
	return PortRange{}, false
}

// ParsePorts turns "3000", "3000-3010" and similar into a list of ports.
func ParsePorts(args []string) ([]int, error) {
	var out []int
	for _, a := range args {
		lo, hi := a, a
		if i := strings.Index(a, "-"); i > 0 {
			lo, hi = a[:i], a[i+1:]
		}
		l, e1 := strconv.Atoi(lo)
		h, e2 := strconv.Atoi(hi)
		if e1 != nil || e2 != nil || l < 1 || h > 65535 || h < l {
			return nil, fmt.Errorf("%q is not a port or a range like 3000-3010", a)
		}
		if h-l > 2000 {
			return nil, fmt.Errorf("range %q is too large (max 2000 ports)", a)
		}
		for p := l; p <= h; p++ {
			out = append(out, p)
		}
	}
	return out, nil
}
