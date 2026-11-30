//go:build windows

// Package winnet reads the Windows connection tables and ends processes.
package winnet

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/botyoiu852/lumio-ports/internal/portscan"
)

var (
	iphlp = windows.NewLazySystemDLL("iphlpapi.dll")
	pTCP  = iphlp.NewProc("GetExtendedTcpTable")
	pUDP  = iphlp.NewProc("GetExtendedUdpTable")
)

const (
	afInet6          = 23
	afInet           = 2
	tcpTableOwnerAll = 5
	udpTableOwner    = 1
	errInsufficient  = 122
)

func table(p *windows.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(0)
	var buf []byte
	for i := 0; i < 6; i++ {
		var ptr unsafe.Pointer
		if size > 0 {
			buf = make([]byte, size)
			ptr = unsafe.Pointer(&buf[0])
		}
		r, _, _ := p.Call(uintptr(ptr), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
		switch r {
		case 0:
			return buf[:size], nil
		case errInsufficient:
			size += 4096 // the table can grow between the two calls
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, fmt.Errorf("the connection table kept changing")
}

// Backend implements portscan.Backend on Windows.
type Backend struct{}

// Sockets returns every TCP and UDP row, IPv4 and IPv6.
func (Backend) Sockets() ([]portscan.Socket, error) {
	var out []portscan.Socket
	b, err := table(pTCP, afInet, tcpTableOwnerAll)
	if err != nil {
		return nil, err
	}
	out = append(out, portscan.ParseTCP4(b)...)
	if b, err = table(pTCP, afInet6, tcpTableOwnerAll); err == nil {
		out = append(out, portscan.ParseTCP6(b)...)
	}
	if b, err = table(pUDP, afInet, udpTableOwner); err == nil {
		out = append(out, portscan.ParseUDP4(b)...)
	}
	if b, err = table(pUDP, afInet6, udpTableOwner); err == nil {
		out = append(out, portscan.ParseUDP6(b)...)
	}
	return out, nil
}

// Procs maps process IDs to names and, where Windows allows it, program paths.
func (Backend) Procs() (map[int]portscan.ProcInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	out := map[int]portscan.ProcInfo{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		pid := int(e.ProcessID)
		out[pid] = portscan.ProcInfo{Name: windows.UTF16ToString(e.ExeFile[:]), Exe: exePath(pid)}
	}
	if p, ok := out[0]; ok {
		p.Name = "System Idle"
		out[0] = p
	}
	return out, nil
}

func exePath(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// Kill ends a process and waits up to three seconds for it to go.
func (Backend) Kill(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return err
	}
	_, _ = windows.WaitForSingleObject(h, 3000)
	return nil
}

// Excluded asks netsh for the TCP ranges Windows reserved.
func (Backend) Excluded() ([]portscan.PortRange, error) {
	out, err := exec.Command("netsh", "int", "ipv4", "show", "excludedportrange", "protocol=tcp").Output()
	if err != nil {
		return nil, err
	}
	return portscan.ParseExcluded(string(out)), nil
}
