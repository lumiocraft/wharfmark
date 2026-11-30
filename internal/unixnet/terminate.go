//go:build linux || darwin

package unixnet

import (
	"fmt"
	"syscall"
	"time"
)

// terminate asks the process to stop (SIGTERM), waits up to three seconds,
// then forces it (SIGKILL).
func terminate(pid int, alive func(int) bool) error {
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 30; i++ {
		if !alive(pid) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		if !alive(pid) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("process %d is still running after SIGKILL", pid)
}
