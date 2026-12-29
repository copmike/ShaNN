package rpc

import (
	"context"
	"testing"

	"ShaNNCore/gen"
	_ "ShaNNCore/internal/distro/all"
	"ShaNNCore/internal/xray"
)

func TestQueryStatsDrainsCountersAndBalancesMaps(t *testing.T) {
	cfg := `{
		"stats": {},
		"policy": {
			"system": {
				"statsOutboundUplink": true,
				"statsOutboundDownlink": true
			}
		},
		"outbounds": [
			{
				"tag": "direct",
				"protocol": "freedom"
			}
		]
	}`
	inst, err := xray.CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed: %v", err)
	}
	setInstance(inst, nil)
	t.Cleanup(func() {
		setInstance(nil, nil)
		_ = inst.Close()
	})

	up, err := inst.Stats.GetOrRegisterCounter("outbound>>>direct>>>traffic>>>uplink")
	if err != nil {
		t.Fatalf("GetOrRegisterCounter uplink failed: %v", err)
	}
	down, err := inst.Stats.GetOrRegisterCounter("outbound>>>direct>>>traffic>>>downlink")
	if err != nil {
		t.Fatalf("GetOrRegisterCounter downlink failed: %v", err)
	}
	asymUp, err := inst.Stats.GetOrRegisterCounter("outbound>>>asym>>>traffic>>>uplink")
	if err != nil {
		t.Fatalf("GetOrRegisterCounter asym uplink failed: %v", err)
	}

	up.Add(1234)
	down.Add(5678)
	asymUp.Add(99)

	s := &server{}
	ctx := context.Background()

	// First call returns accumulated bytes and drains counters to 0.
	resp, err := s.QueryStats(ctx, &gen.EmptyReq{})
	if err != nil {
		t.Fatalf("first QueryStats failed: %v", err)
	}
	if resp.Ups["direct"] != 1234 || resp.Downs["direct"] != 5678 {
		t.Fatalf("first QueryStats direct = (%d, %d), want (1234, 5678)", resp.Ups["direct"], resp.Downs["direct"])
	}
	if resp.Ups["asym"] != 99 {
		t.Fatalf("first QueryStats asym up = %d, want 99", resp.Ups["asym"])
	}
	if val, ok := resp.Downs["asym"]; !ok || val != 0 {
		t.Fatalf("first QueryStats asym down = (%d, %v), want (0, true)", val, ok)
	}

	// Second call with no new traffic must return 0.
	resp, err = s.QueryStats(ctx, &gen.EmptyReq{})
	if err != nil {
		t.Fatalf("second QueryStats failed: %v", err)
	}
	if resp.Ups["direct"] != 0 || resp.Downs["direct"] != 0 {
		t.Fatalf("second idle QueryStats direct = (%d, %d), want (0, 0)", resp.Ups["direct"], resp.Downs["direct"])
	}
	if resp.Ups["asym"] != 0 || resp.Downs["asym"] != 0 {
		t.Fatalf("second idle QueryStats asym = (%d, %d), want (0, 0)", resp.Ups["asym"], resp.Downs["asym"])
	}

	// Third call after new traffic must return only the new delta.
	up.Add(200)
	down.Add(300)
	resp, err = s.QueryStats(ctx, &gen.EmptyReq{})
	if err != nil {
		t.Fatalf("third QueryStats failed: %v", err)
	}
	if resp.Ups["direct"] != 200 || resp.Downs["direct"] != 300 {
		t.Fatalf("third QueryStats direct = (%d, %d), want (200, 300)", resp.Ups["direct"], resp.Downs["direct"])
	}

	// Fourth call idle again must return 0.
	resp, err = s.QueryStats(ctx, &gen.EmptyReq{})
	if err != nil {
		t.Fatalf("fourth QueryStats failed: %v", err)
	}
	if resp.Ups["direct"] != 0 || resp.Downs["direct"] != 0 {
		t.Fatalf("fourth idle QueryStats direct = (%d, %d), want (0, 0)", resp.Ups["direct"], resp.Downs["direct"])
	}
}
