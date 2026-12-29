package rpc

import (
	"context"
	"errors"

	"ShaNNCore/gen"
	"ShaNNCore/internal/netmon"
	"ShaNNCore/internal/xray"
)

func currentEgress() (iface string, mark uint32) {
	return defaultInterfaceFinder(), 0
}

func defaultInterfaceFinder() string {
	ifc := netmon.DefaultInterface()
	if ifc == nil {
		return ""
	}
	return ifc.Name
}

func startEgressMonitor() {
	netmon.Start()
	netmon.Subscribe(func(ifc *netmon.Interface) {
		name := ""
		if ifc != nil {
			name = ifc.Name
		}
		xray.SetEgress(name, 0)
	})
}

func (s *server) GetDefaultInterface(ctx context.Context, in *gen.EmptyReq) (*gen.GetDefaultInterfaceResponse, error) {
	ifc := netmon.DefaultInterface()
	if ifc == nil {
		return nil, errors.New("no default interface")
	}
	return &gen.GetDefaultInterfaceResponse{
		Name:  To(ifc.Name),
		Index: To(int32(ifc.Index)),
	}, nil
}
