//go:build !linux

package xray

import (
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type processResolver struct{}

func newProcessResolver() *processResolver {
	return &processResolver{}
}

func (r *processResolver) resolveInbound(_ *session.Inbound, _ xnet.Destination) (name, path string) {
	return "", ""
}
