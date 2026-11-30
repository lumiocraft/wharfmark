//go:build linux || darwin

package main

import (
	"github.com/lumiocraft/lumio-ports/internal/portscan"
	"github.com/lumiocraft/lumio-ports/internal/unixnet"
)

func newBackend() portscan.Backend { return unixnet.Backend{} }
