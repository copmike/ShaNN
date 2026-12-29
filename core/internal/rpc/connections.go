package rpc

import (
	"context"

	"ShaNNCore/gen"
	"ShaNNCore/internal/xray"
)

func snapshotToProto(c xray.ConnSnapshot) *gen.ConnectionMetaData {
	return &gen.ConnectionMetaData{
		Id:          To(c.ID),
		CreatedAt:   To(c.CreatedAt),
		Upload:      To(c.Upload),
		Download:    To(c.Download),
		Outbound:    To(c.Outbound),
		Network:     To(c.Network),
		Dest:        To(c.Dest),
		Protocol:    To(c.Protocol),
		Domain:      To(c.Domain),
		Process:     To(c.Process),
		ProcessPath: To(c.ProcessPath),
		Chain:       c.Chain,
		ClosedAt:    To(c.ClosedAt),
		Source:      To(c.Source),
		Rule:        To(c.Rule),
	}
}

func (s *server) QueryConnections(ctx context.Context, in *gen.QueryConnectionsReq) (*gen.QueryConnectionsResp, error) {
	tracker := currentTracker()
	if tracker == nil {
		return &gen.QueryConnectionsResp{ClosedSeq: To(xray.CurrentClosedSeq())}, nil
	}
	recentlyClosed, seq := tracker.ClosedAfter(in.GetClosedAfter())
	closed := make([]*gen.ConnectionMetaData, 0, len(recentlyClosed))
	for _, c := range recentlyClosed {
		closed = append(closed, snapshotToProto(c))
	}
	live := tracker.Active()
	active := make([]*gen.ConnectionMetaData, 0, len(live))
	for _, c := range live {
		active = append(active, snapshotToProto(c))
	}
	return &gen.QueryConnectionsResp{Active: active, Closed: closed, ClosedSeq: To(seq)}, nil
}

func (s *server) QueryConnectionCount(ctx context.Context, in *gen.EmptyReq) (*gen.QueryConnectionCountResp, error) {
	tracker := currentTracker()
	if tracker == nil {
		return &gen.QueryConnectionCountResp{}, nil
	}
	tcp, udp := tracker.Count()
	return &gen.QueryConnectionCountResp{Tcp: To(tcp), Udp: To(udp)}, nil
}

func (s *server) CloseConnections(ctx context.Context, in *gen.CloseConnectionsRequest) (*gen.CloseConnectionsResponse, error) {
	if len(in.Ids) == 0 {
		return &gen.CloseConnectionsResponse{Closed: To(int32(0))}, nil
	}
	tracker := currentTracker()
	if tracker == nil {
		return &gen.CloseConnectionsResponse{Error: To("no instance is running")}, nil
	}
	var closed int32
	for _, id := range in.Ids {
		if tracker.CloseByID(id) {
			closed++
		}
	}
	return &gen.CloseConnectionsResponse{Closed: To(closed)}, nil
}
