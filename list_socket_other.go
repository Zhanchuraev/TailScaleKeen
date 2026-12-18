//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func listSocket(string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return errors.New("tunnel socket requires Linux") }
}
