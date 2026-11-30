//go:build !windows && !linux && !darwin

package main

import (
	"fmt"
	"os"

	"github.com/lumiocraft/lumio-ports/internal/portscan"
)

func platformMain(portscan.Options) int {
	fmt.Fprintln(os.Stderr, "lumio-ports supports Windows, Linux and macOS.")
	return 2
}
