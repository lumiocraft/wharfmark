//go:build linux || darwin

package main

import (
	"github.com/lumiocraft/wharfmark/internal/portscan"
	"github.com/lumiocraft/wharfmark/internal/unixnet"
)

func newBackend() portscan.Backend { return unixnet.Backend{} }
