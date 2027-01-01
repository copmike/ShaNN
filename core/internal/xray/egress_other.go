//go:build !linux

package xray

import "syscall"

func tuneUDPSocketBuffers(_ syscall.RawConn) {}

func bindSocketEgress(_ syscall.RawConn, _ string, _ uint32) error {
	return nil
}
