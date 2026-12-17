//go:build !linux || 386

package main

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

func siteBind(string) net.ListenConfig {
	return net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return errors.New("requires Linux") }}
}
func siteOriginal(*net.TCPConn) netip.AddrPort { return netip.AddrPort{} }
