//go:build darwin

// Package unixnet reads sockets and processes on Linux and macOS and ends
// processes with SIGTERM, then SIGKILL.
package unixnet

import (
	"os/exec"
	"strconv"
	"strings"

	"github.com/lumiocraft/lumio-ports/internal/portscan"
)

// Backend implements portscan.Backend for macOS through lsof and ps.
type Backend struct{}

func lsof() ([]portscan.Socket, map[int]portscan.ProcInfo, error) {
	// lsof exits 1 when it finds nothing; keep whatever it printed.
	out, err := exec.Command("lsof", "-nP", "-iTCP", "-iUDP", "-FpcPnT").Output()
	if len(out) == 0 && err != nil {
		return nil, nil, err
	}
	s, p := portscan.ParseLsof(string(out))
	return s, p, nil
}

func (Backend) Sockets() ([]portscan.Socket, error) {
	s, _, err := lsof()
	return s, err
}

func (Backend) Procs() (map[int]portscan.ProcInfo, error) {
	_, p, err := lsof()
	if err != nil {
		return nil, err
	}
	for pid, info := range p {
		if out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output(); err == nil {
			info.Exe = strings.TrimSpace(string(out))
			p[pid] = info
		}
	}
	return p, nil
}

func alive(pid int) bool {
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "stat=").Output()
	st := strings.TrimSpace(string(out))
	return err == nil && st != "" && !strings.HasPrefix(st, "Z")
}

func (Backend) Kill(pid int) error { return terminate(pid, alive) }

// Excluded: macOS has no reserved-port list like Windows does.
func (Backend) Excluded() ([]portscan.PortRange, error) { return nil, nil }
