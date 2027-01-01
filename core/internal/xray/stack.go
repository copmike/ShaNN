package xray

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

type egressTarget struct {
	iface string
	mark  uint32
}

var (
	egressOnce  sync.Once
	egressState atomic.Pointer[egressTarget]
)

func ensureDialerController() {
	egressOnce.Do(func() {
		_ = internet.RegisterDialerController(func(network, address string, c syscall.RawConn) error {
			if strings.HasPrefix(network, "unix") {
				return nil
			}
			host := address
			if h, _, err := net.SplitHostPort(address); err == nil {
				host = h
			}
			if addr, err := netip.ParseAddr(host); err == nil {
				if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
					return nil
				}
			}
			if strings.HasPrefix(network, "udp") {
				tuneUDPSocketBuffers(c)
			}
			target := egressState.Load()
			if target == nil || (target.iface == "" && target.mark == 0) {
				return nil
			}
			return bindSocketEgress(c, target.iface, target.mark)
		})
	})
}

// SetEgress installs a process-wide dialer controller (once) and updates the
// interface/mark used to bind outbound Xray sockets.
func SetEgress(iface string, mark uint32) {
	ensureDialerController()
	egressState.Store(&egressTarget{iface: iface, mark: mark})
}

// Preparer configures egress binding and UDP socket buffer tuning before an Xray instance starts.
func Preparer(egress func() (string, uint32)) func(*core.Instance) error {
	return func(_ *core.Instance) error {
		ensureDialerController()
		if egress != nil {
			SetEgress(egress())
		}
		return nil
	}
}
