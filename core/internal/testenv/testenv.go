// Package testenv builds what a probe batch runs against: the running Xray instance or a throwaway Xray instance.
package testenv

import (
	"ShaNNCore/internal/probe"
	"ShaNNCore/internal/xray"

	"github.com/xtls/xray-core/core"
)

type Env struct {
	Instance *core.Instance
	Tags     []string
	close    func()
}

func (e *Env) Close() {
	if e != nil && e.close != nil {
		e.close()
	}
}

func Current(inst *core.Instance, tags []string, useDefaultOutbound bool) *Env {
	outTags := tags
	if inst.Outbound != nil && inst.Outbound.GetHandler("proxy") != nil && !useDefaultOutbound {
		outTags = []string{"proxy"}
	} else if useDefaultOutbound && inst.Outbound != nil {
		if def := inst.Outbound.GetDefaultHandler(); def != nil && def.Tag() != "" {
			outTags = []string{def.Tag()}
		}
	}
	return &Env{Instance: inst, Tags: outTags, close: func() {}}
}

func Prepare(configJSON string, tags []string, useDefaultOutbound bool, egress func() (string, uint32)) (*Env, error) {
	inst, _, err := xray.StartPrimary(configJSON, false, xray.Preparer(egress))
	if err != nil {
		return nil, err
	}
	routes := probe.CollectXrayProbeRoutes(configJSON)
	probe.RegisterXrayProbeRoutes(inst, routes)

	outTags := tags
	if useDefaultOutbound && inst.Outbound != nil {
		if def := inst.Outbound.GetDefaultHandler(); def != nil && def.Tag() != "" {
			outTags = []string{def.Tag()}
		}
	} else if len(outTags) == 0 {
		outTags = xray.ExtractOutboundTags(configJSON)
	}

	return &Env{
		Instance: inst,
		Tags:     outTags,
		close: func() {
			probe.UnregisterXrayProbeRoutes(inst)
			_ = inst.Close()
		},
	}, nil
}
