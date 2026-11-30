//go:build !windows

package main

import (
	"fmt"
	"os"

	"github.com/lumiocraft/lumio-ports/internal/portscan"
)

func platformMain(portscan.Options) int {
	fmt.Fprintln(os.Stderr, "lumio-ports reads the Windows connection tables. Build and run it on Windows.")
	return 2
}
