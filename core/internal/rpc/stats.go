package rpc

import (
	"context"
	"strings"

	"ShaNNCore/gen"

	"github.com/xtls/xray-core/app/stats"
)

func (s *server) QueryStats(ctx context.Context, in *gen.EmptyReq) (*gen.QueryStatsResp, error) {
	out := &gen.QueryStatsResp{
		Ups:   make(map[string]int64),
		Downs: make(map[string]int64),
	}
	inst := currentInstance()
	if inst == nil || inst.Stats == nil {
		return out, nil
	}
	inst.Stats.VisitCounters(func(name string, c stats.Counter) bool {
		if !strings.HasPrefix(name, "outbound>>>") {
			return true
		}
		rest := strings.TrimPrefix(name, "outbound>>>")
		tag, dir, ok := strings.Cut(rest, ">>>traffic>>>")
		if !ok || tag == "" {
			return true
		}
		switch dir {
		case "uplink":
			out.Ups[tag] = c.Set(0)
			if _, ok := out.Downs[tag]; !ok {
				out.Downs[tag] = 0
			}
		case "downlink":
			out.Downs[tag] = c.Set(0)
			if _, ok := out.Ups[tag]; !ok {
				out.Ups[tag] = 0
			}
		}
		return true
	})
	return out, nil
}
