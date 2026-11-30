//go:build windows

package main

import (
	"github.com/lumiocraft/lumio-ports/internal/portscan"
	"github.com/lumiocraft/lumio-ports/internal/winnet"
)

func newBackend() portscan.Backend { return winnet.Backend{} }
