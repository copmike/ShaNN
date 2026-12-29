package probe

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/Mahdi-zarei/speedtest-go/speedtest"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const FetchServersTimeout = 8 * time.Second
const MaxConcurrentTests = 100

// The GUI matches on this text, so the wording is part of the contract.
var ErrTestAborted = errors.New("test aborted")

type testSession struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
}

var testSess testSession

func (s *testSession) current() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	return s.ctx
}

func (s *testSession) cancelAndRearm() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
}

func TestContext() context.Context { return testSess.current() }

func CancelTests() { testSess.cancelAndRearm() }

// Drains on read: each result is handed to the GUI exactly once.
type resultBuffer[T any] struct {
	results []*T
	mu      sync.Mutex
}

func (b *resultBuffer[T]) AddResult(result *T) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.results = append(b.results, result)
}

func (b *resultBuffer[T]) Results() []*T {
	b.mu.Lock()
	defer b.mu.Unlock()
	res := b.results
	b.results = nil
	return res
}

func (b *resultBuffer[T]) Take(accept func(*T) bool) []*T {
	b.mu.Lock()
	defer b.mu.Unlock()
	var taken []*T
	b.results = slices.DeleteFunc(b.results, func(result *T) bool {
		if !accept(result) {
			return false
		}
		taken = append(taken, result)
		return true
	})
	return taken
}

func (b *resultBuffer[T]) Reclaim(owned []*T) {
	if len(owned) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.results) == 0 {
		return
	}
	drop := make(map[*T]struct{}, len(owned))
	for _, r := range owned {
		drop[r] = struct{}{}
	}
	kept := b.results[:0]
	for _, r := range b.results {
		if _, ours := drop[r]; !ours {
			kept = append(kept, r)
		}
	}
	b.results = kept
}

type batchProbe[T any] struct {
	timeout time.Duration
	cold    bool
	run     func(ctx context.Context, tag string, via *route) *T
	fail    func(tag string, err error, started time.Time) *T
	failure func(*T) *error
	publish func(*T)
}

type route struct {
	dial           func(ctx context.Context, network, address string) (net.Conn, error)
	close          func()
	first, regular time.Duration
	started        time.Time
}

func normalizeConcurrency(maxConcurrency int) int {
	if maxConcurrency <= 0 || maxConcurrency >= 500 {
		return MaxConcurrentTests
	}
	return maxConcurrency
}

func runBatch[T any](ctx context.Context, inst *core.Instance, outboundTags []string, maxConcurrency int, probe batchProbe[T]) []*T {
	probeTag := func(tag string) (res *T) {
		started := time.Now()
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic in a test: %v\n%s", recovered, debug.Stack())
				res = probe.fail(tag, fmt.Errorf("test panicked: %v", recovered), started)
			}
		}()
		if inst.Outbound == nil || inst.Outbound.GetHandler(tag) == nil {
			return probe.fail(tag, fmt.Errorf("no outbound with tag %s found", tag), started)
		}
		via := openRoute(ctx, inst, tag)
		defer via.close()
		via.started = started
		via.first, via.regular = requestTimeouts(inst, tag, probe.timeout)
		return probe.run(ctx, tag, via)
	}
	resMap := make(map[string]*T, len(outboundTags))
	var resAccess sync.Mutex
	limiter := make(chan struct{}, normalizeConcurrency(maxConcurrency))

	store := func(tag string, res *T) {
		resAccess.Lock()
		resMap[tag] = res
		resAccess.Unlock()
	}

	wg := &sync.WaitGroup{}
	wg.Add(len(outboundTags))
	for _, tag := range outboundTags {
		select {
		case <-ctx.Done():
		case limiter <- struct{}{}:
		}
		if ctx.Err() != nil {
			store(tag, probe.fail(tag, ErrTestAborted, time.Now()))
			wg.Done()
			continue
		}

		time.Sleep(2 * time.Millisecond)
		go func(t string) {
			defer wg.Done()
			defer func() { <-limiter }()
			res := probeTag(t)
			aborted := ctx.Err() != nil && *probe.failure(res) != nil
			if aborted {
				*probe.failure(res) = ErrTestAborted
			}
			store(t, res)
			if !aborted {
				probe.publish(res)
			}
		}(tag)
	}

	wg.Wait()

	res := make([]*T, 0, len(outboundTags))
	for _, tag := range outboundTags {
		r, ok := resMap[tag]
		if !ok || r == nil {
			r = probe.fail(tag, errors.New("no result"), time.Now())
		}
		res = append(res, r)
	}
	return res
}

type probeDialer struct {
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	access sync.Mutex
	conns  []net.Conn
	closed bool
}

func (d *probeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.access.Lock()
	closed := d.closed
	d.access.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	conn, err := d.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.access.Lock()
	if d.closed {
		d.access.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	d.conns = append(d.conns, conn)
	d.access.Unlock()
	return conn, nil
}

func (d *probeDialer) Close() {
	d.access.Lock()
	conns := d.conns
	d.conns = nil
	d.closed = true
	d.access.Unlock()
	for _, conn := range conns {
		go func(conn net.Conn) { _ = conn.Close() }(conn)
	}
}

type liveInstanceKey struct{}

// LiveInstance marks a batch run on the live instance.
func LiveInstance(ctx context.Context) context.Context {
	return context.WithValue(ctx, liveInstanceKey{}, true)
}

type cancelOnCloseConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnCloseConn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

func openRoute(ctx context.Context, inst *core.Instance, tag string) *route {
	dialCtx, cancelDials := context.WithCancel(ctx)
	dial := func(reqCtx context.Context, network, addr string) (net.Conn, error) {
		if reqCtx != nil && reqCtx.Err() != nil {
			return nil, reqCtx.Err()
		}
		netPrefix := "tcp:"
		if network == "udp" || network == "udp4" || network == "udp6" {
			netPrefix = "udp:"
		}
		dest, err := xnet.ParseDestination(netPrefix + addr)
		if err != nil {
			return nil, err
		}
		connCtx, cancelConn := context.WithCancel(dialCtx)
		forcedCtx := session.SetForcedOutboundTagToContext(connCtx, tag)
		conn, err := core.Dial(forcedCtx, inst, dest)
		if err != nil {
			cancelConn()
			return nil, err
		}
		return &cancelOnCloseConn{Conn: conn, cancel: cancelConn}, nil
	}
	dialer := &probeDialer{dial: dial}
	return &route{dial: dialer.DialContext, close: func() {
		cancelDials()
		dialer.Close()
	}}
}

func (r *route) httpClient() (*http.Client, func()) {
	transport := &http.Transport{DialContext: r.dial}
	return &http.Client{Transport: transport}, func() {
		r.close()
		transport.CloseIdleConnections()
	}
}

func requestTimeouts(inst *core.Instance, tag string, timeout time.Duration) (first, regular time.Duration) {
	regular, startup := routeProbeTimeout(inst, tag, timeout)
	return regular + startup, regular
}

func getSpeedtestServer(ctx context.Context, via *route) (*speedtest.Server, func(), error) {
	userConfig := &speedtest.UserConfig{
		DialContextFunc: via.dial,
		PingMode:        speedtest.HTTP,
		MaxConnections:  8,
	}
	clt := speedtest.New(speedtest.WithUserConfig(userConfig))
	closeClient := func() {
		via.close()
		if userConfig.T != nil {
			userConfig.T.CloseIdleConnections()
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, via.first)
	defer cancel()
	srv, err := clt.FetchServerListContext(fetchCtx)
	if err != nil {
		closeClient()
		return nil, nil, err
	}
	srv, err = srv.FindServer(nil)
	if err != nil {
		closeClient()
		return nil, nil, err
	}

	if srv.Len() == 0 {
		closeClient()
		return nil, nil, errors.New("no server found for speedTest")
	}

	return srv[0], closeClient, nil
}
