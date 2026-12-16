package main

import (
	"encoding/binary"
	"net"
	"syscall"
)

// Send exactly one Ethernet wake frame. SOCK_DGRAM supplies the link header;
// no IP route, ARP request, UDP listener, TUN or firewall rule is involved.
func sendWake(t wakeTarget, packet []byte) error {
	i, err := net.InterfaceByName(t.Bridge)
	if err != nil || i.Index != t.index || !wakeBridgeReady(*i) {
		return E(wakeChanged)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	dst := &syscall.SockaddrLinklayer{
		Ifindex:  t.index,
		Protocol: binary.NativeEndian.Uint16([]byte{0x08, 0x42}),
		Halen:    6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	return syscall.Sendto(fd, packet, 0, dst)
}
