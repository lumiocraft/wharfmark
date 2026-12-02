//go:build !windows && !linux && !darwin

package main

import (
	"fmt"
	"os"

	"github.com/lumiocraft/wharfmark/internal/portscan"
)

func platformMain(portscan.Options) int {
	fmt.Fprintln(os.Stderr, "wharfmark supports Windows, Linux and macOS.")
	return 2
}
