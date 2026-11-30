//go:build windows || linux || darwin

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lumiocraft/lumio-ports/internal/portscan"
)

func platformMain(o portscan.Options) int {
	be := newBackend()
	switch {
	case o.HoldPort:
		return holdPort()
	case o.SelfTest:
		if err := selfTest(be); err != nil {
			fmt.Fprintln(os.Stderr, "selftest failed:", err)
			return 1
		}
		fmt.Println("selftest ok")
		return 0
	case o.Demo:
		return demo(be)
	}
	return portscan.Run(o, be, os.Stdout, os.Stderr, os.Stdin, os.Getpid())
}

// holdPort listens on a free local port and stays alive. The self-test and
// the demo use it as a stand-in for a dev server that holds a port.
func holdPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 1
	}
	fmt.Printf("PORT %d\n", l.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()
	for {
		time.Sleep(time.Hour)
	}
}

func startHolder() (*exec.Cmd, int, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, 0, err
	}
	cmd := exec.Command(exe, "--hold-port")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, 0, fmt.Errorf("holder did not report a port: %v", err)
	}
	p, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PORT ")))
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, 0, fmt.Errorf("bad holder line %q", line)
	}
	go func() { _ = cmd.Wait() }()
	return cmd, p, nil
}

func selfTest(be portscan.Backend) error {
	// 1. our own listener must show up with our PID
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	socks, err := be.Sockets()
	if err != nil {
		return err
	}
	found := false
	for _, s := range socks {
		if s.LocalPort == port && s.State == "LISTEN" && s.PID == os.Getpid() {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("own listener on port %d not found among %d sockets", port, len(socks))
	}
	procs, err := be.Procs()
	if err != nil || procs[os.Getpid()].Name == "" {
		return fmt.Errorf("process name for our PID missing: %v", err)
	}
	var sb strings.Builder
	if code := portscan.Run(portscan.Options{Ports: []string{strconv.Itoa(port)}}, be, &sb, os.Stderr, strings.NewReader(""), -1); code != 1 ||
		!strings.Contains(sb.String(), "LISTEN") && !strings.Contains(sb.String(), strconv.Itoa(os.Getpid())) {
		return fmt.Errorf("port report wrong (code %d): %s", code, sb.String())
	}
	// 2. the reserved-range list must be readable (empty on Linux and macOS)
	if _, err := be.Excluded(); err != nil {
		return fmt.Errorf("reserved port ranges: %v", err)
	}
	// 3. a child that holds a port gets found and ended
	cmd, cp, err := startHolder()
	if err != nil {
		return err
	}
	defer cmd.Process.Kill()
	sb.Reset()
	code := portscan.Run(portscan.Options{Ports: []string{strconv.Itoa(cp)}, Kill: true, Yes: true}, be, &sb, os.Stderr, strings.NewReader(""), os.Getpid())
	if code != 0 || !strings.Contains(sb.String(), "ended") || !strings.Contains(sb.String(), "now free") {
		return fmt.Errorf("kill flow wrong (code %d): %s", code, sb.String())
	}
	for i := 0; i < 30; i++ {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cp), 200*time.Millisecond)
		if err != nil {
			return nil
		}
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("port %d still accepts connections after the kill", cp)
}

// demo prints a real session. The CI runner runs it and the README images
// are made from its output.
func demo(be portscan.Backend) int {
	cmd, p, err := startHolder()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer cmd.Process.Kill()
	port := strconv.Itoa(p)
	step := func(args ...string) {
		fmt.Println("> lumio-ports " + strings.Join(args, " "))
		o, _ := portscan.ParseArgs(args)
		portscan.Run(o, be, os.Stdout, os.Stdout, strings.NewReader(""), os.Getpid())
		fmt.Println()
	}
	step("--find", strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe"))
	step(port)
	step("--kill", "--yes", port)
	step(port)
	if rs, err := be.Excluded(); err == nil && runtime.GOOS == "windows" {
		best := portscan.PortRange{}
		for _, r := range rs {
			if r.End-r.Start > best.End-best.Start {
				best = r
			}
		}
		if best.End-best.Start >= 20 {
			step(strconv.Itoa(best.Start + 10))
		}
	}
	if runtime.GOOS == "windows" {
		step("--excluded")
	}
	return 0
}
