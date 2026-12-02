//go:build windows

package main

import (
	"github.com/lumiocraft/wharfmark/internal/portscan"
	"github.com/lumiocraft/wharfmark/internal/winnet"
)

func newBackend() portscan.Backend { return winnet.Backend{} }
