package xray

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

const (
	closedHistoryWindow = 10 * time.Second
	closedHistoryLimit  = 1000
)

var closedSeq atomic.Uint64

func init() {
	closedSeq.Store(uint64(time.Now().UnixNano()))
}

type ConnSnapshot struct {
	ID          string
	CreatedAt   int64
	ClosedAt    int64
	Upload      int64
	Download    int64
	Outbound    string
	Network     string
	Dest        string
	Protocol    string
	Domain      string
	Process     string
	ProcessPath string
	Source      string
	Rule        string
	Chain       []string
}

type trackedConn struct {
	id          string
	createdAt   time.Time
	closedAt    time.Time
	upload      atomic.Int64
	download    atomic.Int64
	network     string
	dest        string
	source      string
	process     string
	processPath string
	ctx         context.Context
	cancel      context.CancelFunc
	closeOnce   sync.Once
	onClose     func()
}

func (c *trackedConn) snapshot(closedSeqAt time.Time) ConnSnapshot {
	outboundTag := ""
	protocol := ""
	domain := ""
	if obs := session.OutboundsFromContext(c.ctx); len(obs) > 0 {
		ob := obs[len(obs)-1]
		outboundTag = ob.Tag
		if ob.Target.Address != nil && ob.Target.Address.Family().IsDomain() {
			domain = ob.Target.Address.Domain()
		} else if ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain() {
			domain = ob.RouteTarget.Address.Domain()
		}
	}
	if content := session.ContentFromContext(c.ctx); content != nil {
		protocol = content.Protocol
	}
	var closedAtMs int64
	if !c.closedAt.IsZero() {
		closedAtMs = c.closedAt.UnixMilli()
	} else if !closedSeqAt.IsZero() {
		closedAtMs = closedSeqAt.UnixMilli()
	}
	return ConnSnapshot{
		ID:          c.id,
		CreatedAt:   c.createdAt.UnixMilli(),
		ClosedAt:    closedAtMs,
		Upload:      c.upload.Load(),
		Download:    c.download.Load(),
		Outbound:    outboundTag,
		Network:     c.network,
		Dest:        c.dest,
		Protocol:    protocol,
		Domain:      domain,
		Process:     c.process,
		ProcessPath: c.processPath,
		Source:      c.source,
	}
}

func (c *trackedConn) markClosed() {
	c.closeOnce.Do(func() {
		c.closedAt = time.Now()
		c.cancel()
		if c.onClose != nil {
			c.onClose()
		}
	})
}

type closedRecord struct {
	seq        uint64
	recordedAt time.Time
	snap       ConnSnapshot
}

type Tracker struct {
	inner    routing.Dispatcher
	resolver *processResolver

	mu     sync.Mutex
	active map[string]*trackedConn
	closed []closedRecord
}

func NewTracker(inner routing.Dispatcher) *Tracker {
	return &Tracker{
		inner:    inner,
		resolver: newProcessResolver(),
		active:   make(map[string]*trackedConn),
	}
}

func (t *Tracker) Start() error { return nil }
func (t *Tracker) Close() error {
	t.mu.Lock()
	conns := make([]*trackedConn, 0, len(t.active))
	for _, c := range t.active {
		conns = append(conns, c)
	}
	t.mu.Unlock()
	for _, c := range conns {
		c.cancel()
	}
	return nil
}

func (t *Tracker) begin(ctx context.Context, dest net.Destination) (context.Context, *trackedConn) {
	id, err := uuid.NewV4()
	var idStr string
	if err == nil {
		idStr = id.String()
	} else {
		idStr = time.Now().Format("150405.000000000")
	}
	cctx, cancel := context.WithCancel(ctx)
	if len(session.OutboundsFromContext(cctx)) == 0 {
		cctx = session.ContextWithOutbounds(cctx, []*session.Outbound{{Target: dest}})
	}
	if session.ContentFromContext(cctx) == nil {
		cctx = session.ContextWithContent(cctx, &session.Content{})
	}
	network := "tcp"
	if dest.Network == net.Network_UDP {
		network = "udp"
	}
	source := ""
	var procName, procPath string
	if in := session.InboundFromContext(cctx); in != nil {
		// Prevent splice copies from bypassing countingWriter on downlink.
		in.CanSpliceCopy = 3
		if in.Source.IsValid() {
			source = in.Source.NetAddr()
		}
		if t.resolver != nil {
			procName, procPath = t.resolver.resolveInbound(in, dest)
		}
	}
	destStr := dest.NetAddr()
	tc := &trackedConn{
		id:          idStr,
		createdAt:   time.Now(),
		network:     network,
		dest:        destStr,
		source:      source,
		process:     procName,
		processPath: procPath,
		ctx:         cctx,
		cancel:      cancel,
	}
	tc.onClose = func() {
		t.finish(tc)
	}
	t.mu.Lock()
	t.active[idStr] = tc
	t.mu.Unlock()
	return cctx, tc
}

func (t *Tracker) finish(tc *trackedConn) {
	snap := tc.snapshot(tc.closedAt)
	now := time.Now()
	t.mu.Lock()
	delete(t.active, tc.id)
	t.pruneLocked(now)
	if len(t.closed) >= closedHistoryLimit {
		drop := len(t.closed) - closedHistoryLimit + 1
		clear(t.closed[:drop])
		t.closed = t.closed[drop:]
	}
	t.closed = append(t.closed, closedRecord{
		seq:        closedSeq.Add(1),
		recordedAt: now,
		snap:       snap,
	})
	t.mu.Unlock()
}

func (t *Tracker) pruneLocked(now time.Time) {
	expired := 0
	for expired < len(t.closed) && now.Sub(t.closed[expired].recordedAt) >= closedHistoryWindow {
		expired++
	}
	if expired > 0 {
		clear(t.closed[:expired])
		t.closed = t.closed[expired:]
	}
}

func (t *Tracker) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	cctx, tc := t.begin(ctx, dest)
	link, err := t.inner.Dispatch(cctx, dest)
	if err != nil {
		tc.markClosed()
		return nil, err
	}
	return &buf.Link{
		Reader: &countingReader{Reader: link.Reader, counter: &tc.download, onDone: tc.markClosed},
		Writer: &countingWriter{Writer: link.Writer, counter: &tc.upload, onDone: tc.markClosed},
	}, nil
}

func (t *Tracker) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	cctx, tc := t.begin(ctx, dest)
	defer tc.markClosed()
	wrapped := &buf.Link{
		Reader: &countingReader{Reader: link.Reader, counter: &tc.upload},
		Writer: &countingWriter{Writer: link.Writer, counter: &tc.download},
	}
	return t.inner.DispatchLink(cctx, dest, wrapped)
}

func (t *Tracker) Active() []ConnSnapshot {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ConnSnapshot, 0, len(t.active))
	for _, tc := range t.active {
		out = append(out, tc.snapshot(time.Time{}))
	}
	return out
}

func (t *Tracker) ClosedAfter(cursor uint64) ([]ConnSnapshot, uint64) {
	if t == nil {
		return nil, closedSeq.Load()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(time.Now())
	latest := closedSeq.Load()
	if cursor > latest {
		cursor = 0
	}
	start := len(t.closed)
	for start > 0 && t.closed[start-1].seq > cursor {
		start--
	}
	out := make([]ConnSnapshot, 0, len(t.closed)-start)
	for _, rec := range t.closed[start:] {
		out = append(out, rec.snap)
	}
	return out, latest
}

func (t *Tracker) Count() (tcp, udp int32) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tc := range t.active {
		if tc.network == "udp" {
			udp++
		} else {
			tcp++
		}
	}
	return tcp, udp
}

func (t *Tracker) CloseByID(id string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	tc := t.active[id]
	t.mu.Unlock()
	if tc == nil {
		return false
	}
	tc.markClosed()
	return true
}

func CurrentClosedSeq() uint64 {
	return closedSeq.Load()
}

type countingReader struct {
	buf.Reader
	counter *atomic.Int64
	onDone  func()
}

func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if n := mb.Len(); n > 0 {
		r.counter.Add(int64(n))
	}
	if err != nil && r.onDone != nil {
		r.onDone()
	}
	return mb, err
}

func (r *countingReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if tr, ok := r.Reader.(buf.TimeoutReader); ok {
		mb, err := tr.ReadMultiBufferTimeout(timeout)
		if n := mb.Len(); n > 0 {
			r.counter.Add(int64(n))
		}
		if err != nil && r.onDone != nil {
			r.onDone()
		}
		return mb, err
	}
	return r.ReadMultiBuffer()
}

func (r *countingReader) Interrupt() {
	common.Interrupt(r.Reader)
	if r.onDone != nil {
		r.onDone()
	}
}

type countingWriter struct {
	buf.Writer
	counter *atomic.Int64
	onDone  func()
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	err := w.Writer.WriteMultiBuffer(mb)
	if n > 0 {
		w.counter.Add(int64(n))
	}
	if err != nil && w.onDone != nil {
		w.onDone()
	}
	return err
}

func (w *countingWriter) Close() error {
	err := common.Close(w.Writer)
	if w.onDone != nil {
		w.onDone()
	}
	return err
}

func (w *countingWriter) Interrupt() {
	common.Interrupt(w.Writer)
	if w.onDone != nil {
		w.onDone()
	}
}
