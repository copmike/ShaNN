package rpc

import (
	"context"
	"errors"
	"time"

	"ShaNNCore/gen"
	"ShaNNCore/internal/netmon"
	"ShaNNCore/internal/probe"
)

var errInstanceNotRunning = errors.New("Instance is not running")

func (s *server) Test(ctx context.Context, in *gen.TestReq) (*gen.TestResp, error) {
	testCtx := probe.TestContext()
	if in.GetTestCurrent() {
		testCtx = probe.LiveInstance(testCtx)
	}
	env, err := prepareTestEnv(in.GetTestCurrent(), in.GetConfig(), in.OutboundTags, in.GetUseDefaultOutbound())
	if err != nil {
		if errors.Is(err, errInstanceNotRunning) {
			return &gen.TestResp{Results: []*gen.URLTestResp{{
				OutboundTag: To("proxy"),
				LatencyMs:   To(int32(0)),
				Error:       To(err.Error()),
			}}}, nil
		}
		return nil, err
	}
	defer env.Close()

	outage, stopWatch := probe.WatchOutage(netmon.Default())
	defer stopWatch()

	const twice = true
	results := probe.BatchURLTest(testCtx, env.Instance, env.Tags, in.GetUrl(),
		int(in.GetMaxConcurrency()), twice, time.Duration(in.GetTestTimeoutMs())*time.Millisecond, in.GetCheckStall())

	out := &gen.TestResp{
		Results: make([]*gen.URLTestResp, 0, len(results)),
	}
	for _, result := range results {
		mapped := urlTestResultToProto(result)
		mapped.Inconclusive = To(result.Inconclusive(outage))
		mapped.Stalled = To(result.Froze(outage))
		out.Results = append(out.Results, mapped)
	}
	return out, nil
}

func urlTestResultToProto(result *probe.URLTestResult) *gen.URLTestResp {
	return &gen.URLTestResp{
		OutboundTag: To(result.Tag),
		LatencyMs:   To(int32(result.Duration.Milliseconds())),
		Error:       To(errorText(result.Error)),
	}
}

func (s *server) StopTest(ctx context.Context, in *gen.EmptyReq) (*gen.EmptyResp, error) {
	probe.CancelTests()
	return &gen.EmptyResp{}, nil
}

func (s *server) QueryURLTest(ctx context.Context, in *gen.EmptyReq) (*gen.QueryURLTestResponse, error) {
	out := &gen.QueryURLTestResponse{}
	for _, result := range probe.URLReporter.Results() {
		out.Results = append(out.Results, urlTestResultToProto(result))
	}
	return out, nil
}

func (s *server) IPTest(ctx context.Context, in *gen.IPTestRequest) (*gen.IPTestResp, error) {
	const current = false
	testCtx := probe.TestContext()
	env, err := prepareTestEnv(current, in.GetConfig(), in.OutboundTags, in.GetUseDefaultOutbound())
	if err != nil {
		return nil, err
	}
	defer env.Close()

	timeout := time.Duration(in.GetTestTimeoutMs()) * time.Millisecond
	results := probe.BatchIPTest(testCtx, env.Instance, env.Tags,
		int(in.GetMaxConcurrency()), !current, timeout, in.GetProvider())

	out := &gen.IPTestResp{}
	for _, result := range results {
		out.Results = append(out.Results, ipTestResultToProto(result))
	}
	return out, nil
}

func (s *server) QueryIPTest(ctx context.Context, in *gen.EmptyReq) (*gen.QueryIPTestResponse, error) {
	out := &gen.QueryIPTestResponse{}
	for _, result := range probe.IPReporter.Results() {
		out.Results = append(out.Results, ipTestResultToProto(result))
	}
	return out, nil
}

func ipTestResultToProto(result *probe.IPTestResult) *gen.IPTestRes {
	return &gen.IPTestRes{
		OutboundTag: To(result.Tag),
		Ip:          To(result.Result.IP),
		CountryCode: To(result.Result.CountryCode),
		Error:       To(errorText(result.Error)),
	}
}
