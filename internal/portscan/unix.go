package portscan

import (
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// UnixSocket is a socket row from /proc/net with the kernel inode that links
// it to the process that owns it.
type UnixSocket struct {
	Socket
	Inode uint64
}

var procTCPStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RCVD", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSED", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// procAddr decodes "0100007F:0BB8" (IPv4) or a 32-digit IPv6 form. Both store
// each 32-bit word in the machine's byte order, which is little endian on
// every platform Linux builds of this tool target.
func procAddr(s string) (string, int, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	p, err := strconv.ParseUint(s[i+1:], 16, 32)
	if err != nil || p > 65535 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil {
		return "", 0, false
	}
	switch len(raw) {
	case 4:
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), int(p), true
	case 16:
		b := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for k := 0; k < 4; k++ {
				b[w*4+k] = raw[w*4+3-k]
			}
		}
		return "[" + net.IP(b).String() + "]", int(p), true
	}
	return "", 0, false
}

// ParseProcNet reads the text of /proc/net/tcp, tcp6, udp or udp6.
// proto is "TCP" or "UDP". Lines it cannot read are skipped.
func ParseProcNet(text, proto string) []UnixSocket {
	var out []UnixSocket
	for n, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if n == 0 || len(f) < 10 {
			continue
		}
		la, lp, ok := procAddr(f[1])
		if !ok {
			continue
		}
		ra, rp, ok := procAddr(f[2])
		if !ok {
			continue
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			continue
		}
		s := Socket{Proto: proto, LocalAddr: la, LocalPort: lp}
		if proto == "TCP" {
			st, ok := procTCPStates[strings.ToUpper(f[3])]
			if !ok {
				st = "STATE_" + f[3]
			}
			s.State = st
			if st != "LISTEN" {
				s.RemoteAddr, s.RemotePort = ra, rp
			}
		}
		out = append(out, UnixSocket{Socket: s, Inode: inode})
	}
	return out
}

// ParseLsof reads the output of: lsof -nP -iTCP -iUDP -F pcPnT
// Each process starts with a "p" line. Each socket starts with a "P" line.
func ParseLsof(text string) ([]Socket, map[int]ProcInfo) {
	var out []Socket
	procs := map[int]ProcInfo{}
	pid := 0
	var cur *Socket
	flush := func() {
		if cur != nil && cur.LocalPort > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) < 2 {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
		case 'c':
			p := procs[pid]
			p.Name = v
			procs[pid] = p
		case 'P':
			flush()
			cur = &Socket{Proto: strings.ToUpper(v), PID: pid}
		case 'n':
			if cur == nil {
				continue
			}
			local, remote := v, ""
			if i := strings.Index(v, "->"); i >= 0 {
				local, remote = v[:i], v[i+2:]
			}
			cur.LocalAddr, cur.LocalPort = splitHostPort(local)
			if remote != "" {
				cur.RemoteAddr, cur.RemotePort = splitHostPort(remote)
			}
		case 'T':
			if cur != nil && strings.HasPrefix(v, "ST=") {
				cur.State = strings.TrimPrefix(v, "ST=")
			}
		}
	}
	flush()
	return out, procs
}

func splitHostPort(s string) (string, int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, 0
	}
	p, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return s, 0
	}
	return s[:i], p
}

// ParseProcStat gives the one-letter state from the text of /proc/PID/stat.
// The name sits in brackets and may hold spaces, so read after the last ")".
func ParseProcStat(text string) (string, error) {
	i := strings.LastIndexByte(text, ')')
	if i < 0 || i+2 >= len(text) {
		return "", fmt.Errorf("unexpected stat format")
	}
	return text[i+2 : i+3], nil
}
