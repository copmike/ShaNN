//go:build linux

package netmon

import (
	"bufio"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func (m *Monitor) run() {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err == nil {
		sa := &unix.SockaddrNetlink{
			Family: unix.AF_NETLINK,
			Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
		}
		if err = unix.Bind(fd, sa); err != nil {
			_ = unix.Close(fd)
			fd = -1
		}
	} else {
		fd = -1
	}

	wake := make(chan struct{}, 1)
	if fd >= 0 {
		go func() {
			buf := make([]byte, 4096)
			for {
				_, _, rerr := unix.Recvfrom(fd, buf, 0)
				if rerr != nil {
					if rerr == unix.EINTR {
						continue
					}
					return
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}()
		defer func() { _ = unix.Close(fd) }()
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-wake:
			m.refresh()
		case <-ticker.C:
			m.refresh()
		}
	}
}

func detectDefaultInterface(excluded string) *Interface {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()

	var best *Interface
	bestMetric := int(^uint(0) >> 1)

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return nil
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&unix.RTF_UP == 0 {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			metric = 0
		}
		if metric >= bestMetric {
			continue
		}
		iface, err := net.InterfaceByName(fields[0])
		if err != nil || isIgnoredInterface(iface, excluded) {
			continue
		}
		bestMetric = metric
		best = interfaceFromNet(iface)
	}
	return best
}
