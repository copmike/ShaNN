//go:build !linux

package xray

import "syscall"

func bindSocketEgress(_ syscall.RawConn, _ string, _ uint32) error {
	return nil
}
