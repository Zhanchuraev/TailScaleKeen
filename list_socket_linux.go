package main

import "syscall"

func listSocket(tun string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		if !netTun.MatchString(tun) && !lanBridgeRE.MatchString(tun) {
			return syscall.EINVAL
		}
		var err error
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, tun)
		}); e != nil {
			return e
		}
		return err
	}
}
