//go:build linux

package xray

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindSocketEgress(c syscall.RawConn, iface string, mark uint32) error {
	var setErr error
	err := c.Control(func(fd uintptr) {
		if mark != 0 {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
				setErr = err
				return
			}
		}
		if iface != "" {
			if err := unix.BindToDevice(int(fd), iface); err != nil {
				setErr = err
			}
		}
	})
	if err != nil {
		return err
	}
	if errors.Is(setErr, unix.EPERM) || errors.Is(setErr, unix.EACCES) {
		return nil
	}
	return setErr
}
