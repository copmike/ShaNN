//go:build !linux

package rpc

import (
	"syscall"

	"ShaNNCore/internal/netmon"
)

func bindToInterfaceControl(*netmon.Interface) func(string, string, syscall.RawConn) error {
	return nil
}
