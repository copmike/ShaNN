//go:build linux

package xray

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// Requested UDP socket buffer size (4 MiB; Linux doubles internally to 8 MiB
// for kernel accounting). Prevents high-RTT UDP burst drops on WireGuard/QUIC.
const udpSocketBufferBytes = 4 * 1024 * 1024

func tuneUDPSocketBuffers(c syscall.RawConn) {
	_ = c.Control(func(fd uintptr) {
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, udpSocketBufferBytes); err != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, udpSocketBufferBytes)
		}
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, udpSocketBufferBytes); err != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, udpSocketBufferBytes)
		}
	})
}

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
