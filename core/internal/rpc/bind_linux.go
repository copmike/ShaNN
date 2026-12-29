//go:build linux

package rpc

import (
	"syscall"

	"ShaNNCore/internal/netmon"
	"golang.org/x/sys/unix"
)

func bindToInterfaceControl(ifc *netmon.Interface) func(string, string, syscall.RawConn) error {
	if ifc == nil || ifc.Name == "" {
		return nil
	}
	name := ifc.Name
	return func(_, _ string, c syscall.RawConn) error {
		var setErr error
		err := c.Control(func(fd uintptr) {
			setErr = unix.BindToDevice(int(fd), name)
		})
		if err != nil {
			return err
		}
		return setErr
	}
}
