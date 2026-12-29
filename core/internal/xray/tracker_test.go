package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "ShaNNCore/internal/distro/all"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func pickFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestProcessResolverTCP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantName := filepath.Base(exe)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	in := &session.Inbound{
		Source: xnet.DestinationFromAddr(serverConn.RemoteAddr()),
		Local:  xnet.DestinationFromAddr(serverConn.LocalAddr()),
	}
	r := newProcessResolver()
	name, path := r.resolveInbound(in, xnet.TCPDestination(xnet.LocalHostIP, 80))
	if name != wantName || path != exe {
		t.Fatalf("resolveInbound TCP = (%q, %q), want (%q, %q)", name, path, wantName, exe)
	}
}

func TestProcessResolverUnconnectedUDP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantName := filepath.Base(exe)

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer conn.Close()

	in := &session.Inbound{
		Source: xnet.DestinationFromAddr(conn.LocalAddr()),
	}
	dest := xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), 5353)
	r := newProcessResolver()
	name, path := r.resolveInbound(in, dest)
	if name != wantName || path != exe {
		t.Fatalf("resolveInbound UDP = (%q, %q), want (%q, %q)", name, path, wantName, exe)
	}
}

func TestProcessResolverMissing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	unusedPort := pickFreeTCPPort(t)
	in := &session.Inbound{
		Source: xnet.TCPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), xnet.Port(unusedPort)),
		Local:  xnet.TCPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), 1),
	}
	r := newProcessResolver()
	name, path := r.resolveInbound(in, xnet.TCPDestination(xnet.LocalHostIP, 80))
	if name != "" || path != "" {
		t.Fatalf("resolveInbound missing = (%q, %q), want (\"\", \"\")", name, path)
	}
}

func TestTrackerMixedInboundEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantName := filepath.Base(exe)

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo Listen failed: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	mixedPort := pickFreeTCPPort(t)
	cfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"tag": "mixed-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "mixed",
				"settings": {"udp": true}
			}
		],
		"outbounds": [
			{
				"tag": "direct",
				"protocol": "freedom"
			}
		]
	}`, mixedPort)

	inst, tracker, err := StartPrimary(cfg, true, nil)
	if err != nil {
		t.Fatalf("StartPrimary failed: %v", err)
	}
	defer func() {
		_ = tracker.Close()
		_ = inst.Close()
	}()

	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", mixedPort), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial mixed inbound failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// SOCKS5 greeting (no auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write SOCKS5 greeting failed: %v", err)
	}
	greetReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, greetReply); err != nil {
		t.Fatalf("read SOCKS5 greeting reply failed: %v", err)
	}
	if greetReply[0] != 0x05 || greetReply[1] != 0x00 {
		t.Fatalf("unexpected SOCKS5 greeting reply: %v", greetReply)
	}

	// SOCKS5 CONNECT 127.0.0.1:<echoPort>.
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(echoPort))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write SOCKS5 CONNECT failed: %v", err)
	}
	connReply := make([]byte, 10)
	if _, err := io.ReadFull(conn, connReply); err != nil {
		t.Fatalf("read SOCKS5 CONNECT reply failed: %v", err)
	}
	if connReply[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed with code %d", connReply[1])
	}

	payload := []byte("hello tracker")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload failed: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, echoed); err != nil {
		t.Fatalf("read echoed payload failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed = %q, want %q", echoed, payload)
	}

	wantDestSuffix := fmt.Sprintf(":%d", echoPort)
	var snap ConnSnapshot
	var found bool
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		for _, s := range tracker.Active() {
			if strings.HasSuffix(s.Dest, wantDestSuffix) {
				snap = s
				found = true
				break
			}
		}
		if found && snap.Upload > 0 && snap.Download > 0 && snap.Outbound == "direct" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		closed, _ := tracker.ClosedAfter(0)
		for _, s := range closed {
			if strings.HasSuffix(s.Dest, wantDestSuffix) {
				snap = s
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatalf("did not find tracked connection to %s", wantDestSuffix)
	}
	if snap.Process != wantName || snap.ProcessPath != exe {
		t.Fatalf("snapshot process = (%q, %q), want (%q, %q)", snap.Process, snap.ProcessPath, wantName, exe)
	}
	if strings.HasPrefix(snap.Source, "tcp:") || !strings.Contains(snap.Source, "127.0.0.1:") {
		t.Fatalf("snapshot source = %q, expected bare ip:port without tcp: prefix", snap.Source)
	}
	if snap.Outbound != "direct" {
		t.Fatalf("snapshot outbound = %q, want \"direct\"", snap.Outbound)
	}
	if snap.Upload <= 0 || snap.Download <= 0 {
		t.Fatalf("snapshot bytes = (up=%d, down=%d), want both > 0", snap.Upload, snap.Download)
	}
}

type stubDispatcher struct {
	outboundTag string
}

func (s *stubDispatcher) Start() error { return nil }
func (s *stubDispatcher) Close() error { return nil }
func (s *stubDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	return nil, nil
}
func (s *stubDispatcher) DispatchLink(ctx context.Context, _ xnet.Destination, _ *buf.Link) error {
	obs := session.OutboundsFromContext(ctx)
	if len(obs) > 0 {
		obs[len(obs)-1].Tag = s.outboundTag
	}
	return nil
}

func TestTrackerDispatchLinkCapturesOutboundWithoutPreexistingSlice(t *testing.T) {
	before := CurrentClosedSeq()
	tracker := NewTracker(&stubDispatcher{outboundTag: "tun-direct"})
	dest := xnet.TCPDestination(xnet.IPAddress(net.IPv4(1, 1, 1, 1)), 443)
	link := &buf.Link{
		Reader: buf.NewReader(bytes.NewReader(nil)),
		Writer: buf.Discard,
	}
	if err := tracker.DispatchLink(context.Background(), dest, link); err != nil {
		t.Fatalf("DispatchLink failed: %v", err)
	}
	closed, _ := tracker.ClosedAfter(before)
	if len(closed) != 1 {
		t.Fatalf("expected 1 closed snapshot, got %d", len(closed))
	}
	if closed[0].Outbound != "tun-direct" {
		t.Fatalf("closed outbound = %q, want \"tun-direct\"", closed[0].Outbound)
	}
	if closed[0].Dest != dest.NetAddr() {
		t.Fatalf("closed dest = %q, want %q", closed[0].Dest, dest.NetAddr())
	}
}
