//go:build linux

// Package unixnet reads sockets and processes on Linux and macOS and ends
// processes with SIGTERM, then SIGKILL.
package unixnet

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lumiocraft/lumio-ports/internal/portscan"
)

// Backend implements portscan.Backend for Linux through /proc.
type Backend struct{}

func (Backend) Sockets() ([]portscan.Socket, error) {
	owners := inodeOwners()
	var out []portscan.Socket
	read := false
	for _, t := range []struct{ file, proto string }{
		{"tcp", "TCP"}, {"tcp6", "TCP"}, {"udp", "UDP"}, {"udp6", "UDP"},
	} {
		b, err := os.ReadFile("/proc/net/" + t.file)
		if err != nil {
			continue
		}
		read = true
		for _, s := range portscan.ParseProcNet(string(b), t.proto) {
			s.PID = owners[s.Inode]
			out = append(out, s.Socket)
		}
	}
	if !read {
		return nil, os.ErrNotExist
	}
	return out, nil
}

// inodeOwners maps socket inodes to PIDs. Without root it only sees the
// current user's processes; the rest show up with PID 0.
func inodeOwners() map[uint64]int {
	m := map[uint64]int{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(d + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(d + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 64)
			if err == nil {
				m[n] = pid
			}
		}
	}
	return m
}

func (Backend) Procs() (map[int]portscan.ProcInfo, error) {
	out := map[int]portscan.ProcInfo{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		name, err := os.ReadFile(d + "/comm")
		if err != nil {
			continue
		}
		exe, _ := os.Readlink(d + "/exe")
		out[pid] = portscan.ProcInfo{Name: strings.TrimSpace(string(name)), Exe: exe}
	}
	return out, nil
}

// alive is false for a process that is gone or only a zombie.
func alive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	st, err := portscan.ParseProcStat(string(b))
	return err == nil && st != "Z" && st != "X"
}

func (Backend) Kill(pid int) error { return terminate(pid, alive) }

// Excluded: Linux has no reserved-port list like Windows does.
func (Backend) Excluded() ([]portscan.PortRange, error) { return nil, nil }
