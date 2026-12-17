//go:build linux && !386

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

func siteBind(device string) net.ListenConfig {
	return net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			e = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		}); err != nil {
			return err
		}
		return e
	}}
}

// Netfilter SO_ORIGINAL_DST returns a sockaddr_in in network byte order.
func siteOriginal(c *net.TCPConn) netip.AddrPort {
	fd, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}
	}
	var b [16]byte
	n := uint32(len(b))
	var errno syscall.Errno
	if fd.Control(func(s uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, s, syscall.SOL_IP, 80, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
	}) != nil || errno != 0 || n < 8 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[2:4]))
}
