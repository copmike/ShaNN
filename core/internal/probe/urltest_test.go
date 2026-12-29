package probe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	_ "ShaNNCore/internal/distro/all"
	"ShaNNCore/internal/xray"

	"github.com/xtls/xray-core/core"
)

func startFreedomTestCore(t *testing.T) *core.Instance {
	t.Helper()
	const cfg = `{
		"log": {"loglevel": "none"},
		"outbounds": [
			{"tag": "proxy", "protocol": "freedom", "settings": {}}
		],
		"routing": {"domainStrategy": "AsIs"}
	}`
	inst, err := xray.StartInstance(cfg, nil)
	if err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func TestBatchURLTestKeepAlive(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	inst := startFreedomTestCore(t)
	results := BatchURLTest(context.Background(), inst, []string{"proxy"}, srv.URL, 1, true, 5*time.Second, false)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Error != nil {
		t.Fatalf("unexpected URL test error: %v", results[0].Error)
	}
	if got := requests.Load(); got < 2 {
		t.Fatalf("expected at least 2 requests (twice=true), got %d", got)
	}
}

func TestBatchURLTestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	inst := startFreedomTestCore(t)
	start := time.Now()
	results := BatchURLTest(context.Background(), inst, []string{"proxy"}, srv.URL, 1, false, 300*time.Millisecond, false)
	elapsed := time.Since(start)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !errors.Is(results[0].Error, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", results[0].Error)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}
