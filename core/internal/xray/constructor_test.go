package xray

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "ShaNNCore/internal/distro/all"

	appdns "github.com/xtls/xray-core/app/dns"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/proxyman"
	routingsession "github.com/xtls/xray-core/app/router/session"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
)

func TestCheckXrayConfigPatternihaFeatures(t *testing.T) {
	cfg := `{
		"dns": {
			"servers": ["https://8.8.8.8/dns-query"],
			"useSystemHosts": true,
			"skipHostsWhenFakeEnable": true
		},
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {
					"address": "example.com",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				},
				"streamSettings": {
					"network": "raw",
					"security": "tls",
					"tlsSettings": {
						"serverName": "example.com",
						"fingerprint": "hellochrome_120",
						"curvePreferences": ["X25519MLKEM768", "X25519"],
						"enableSessionResumption": true,
						"tlsHandshakeTimeout": 8000
					},
					"sockopt": {
						"dialMode": "Decoy222.auto.chatgpt.com",
						"tcpHandshakeTimeout": 5000,
						"tcpKeepAliveCount": 3,
						"tcpUserTimeout": 10000,
						"fallback": {
							"failedDialFallbackDialerProxy": "direct",
							"noResponseFallbackDialerProxy": "direct",
							"noIPFallbackDialerProxy": "direct",
							"maxBufferSize": 16384,
							"waitMs": 1500,
							"passPrimaryConnAddress": true
						},
						"happyEyeballs": {
							"prioritizeIPv6": false,
							"tryDelayMs": 250,
							"interleave": 1,
							"maxConcurrentTry": 4,
							"successDefinition": "tlsHandshakeComplete",
							"assuranceFirstInterleave": true
						}
					}
				}
			},
			{
				"tag": "direct",
				"protocol": "freedom",
				"settings": {
					"close": {
						"timeoutMs": 30,
						"onTimeout": "pass",
						"nonHTTP": "pass",
						"noHost": "pass",
						"rewriteHost": "example.com",
						"originalHostHeader": "X-Orig-Host",
						"setHeaders": {"Connection": "close"},
						"removeHeaders": ["X-Test"],
						"removeHeaderSpace": true
					}
				},
				"streamSettings": {
					"finalmask": {
						"tcp4": [
							{"type": "merge", "settings": {"times": 100, "delayMs": 30, "maxBytes": 16384}}
						],
						"tcp6": [
							{"type": "borrow", "settings": {"borrowBytesHex": "0016"}}
						]
					},
					"sockopt": {
						"dialMode": "oob.0,0;ttl.10"
					}
				}
			}
		]
	}`
	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("expected patterniha Xray-core config to pass, got: %v", err)
	}
}

func TestCheckXrayConfigRejectsAllowInsecure(t *testing.T) {
	cfg := `{
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {
					"address": "example.com",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				},
				"streamSettings": {
					"network": "raw",
					"security": "tls",
					"tlsSettings": {
						"serverName": "example.com",
						"allowInsecure": true
					}
				}
			}
		]
	}`
	err := CheckXrayConfig(cfg)
	if err == nil {
		t.Fatal("expected allowInsecure: true to be rejected by patterniha/Xray-core")
	}
	if !strings.Contains(err.Error(), "allowInsecure") {
		t.Fatalf("expected error mentioning allowInsecure, got: %v", err)
	}
}

func customFullConfigJSON(inboundsJSON, extraRuleJSON string) string {
	return fmt.Sprintf(`{
		"dns": {
			"hosts": {
				"domain:googleapis.cn": "googleapis.com"
			},
			"queryStrategy": "UseIP",
			"servers": [
				"1.1.1.1",
				{
					"address": "1.1.1.1",
					"domains": [],
					"port": 53
				},
				{
					"address": "8.8.8.8",
					"domains": [],
					"port": 53
				}
			]
		},
		"inbounds": %s,
		"outbounds": [
			{
				"protocol": "vless",
				"settings": {
					"address": "104.16.0.0",
					"encryption": "none",
					"flow": "",
					"id": "11111111-1111-1111-1111-111111111111",
					"port": 443
				},
				"streamSettings": {
					"finalmask": {
						"tcp": [
							{
								"settings": {
									"delays": ["0"],
									"lengths": ["0", "104", "1"],
									"maxSplit": "0",
									"packets": "tlshello"
								},
								"type": "fragment"
							},
							{
								"settings": {
									"delays": ["1"],
									"lengths": ["114", "1"],
									"maxSplit": "11",
									"packets": "1-1"
								},
								"type": "fragment"
							}
						]
					},
					"network": "ws",
					"security": "tls",
					"tlsSettings": {
						"cipherSuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
						"fingerprint": "unsafe",
						"serverName": "example.com"
					},
					"wsSettings": {
						"host": "example.com",
						"path": "/path"
					}
				},
				"tag": "proxy"
			},
			{
				"protocol": "freedom",
				"tag": "direct"
			},
			{
				"protocol": "freedom",
				"settings": {
					"firewall": [
						{
							"action": "block",
							"delay": 0,
							"logLevel": "none"
						}
					]
				},
				"tag": "block"
			},
			{
				"protocol": "dns",
				"settings": {
					"userLevel": 12
				},
				"tag": "dns-out"
			}
		],
		"remarks": "FI CF",
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				%s
				{
					"ip": ["1.1.1.1"],
					"outboundTag": "proxy",
					"port": "53"
				},
				{
					"ip": ["8.8.8.8"],
					"outboundTag": "direct",
					"port": "53"
				},
				{
					"ip": [
						"10.0.0.0/8",
						"172.16.0.0/12",
						"192.168.0.0/16",
						"169.254.0.0/16",
						"224.0.0.0/4",
						"255.255.255.255"
					],
					"outboundTag": "direct"
				}
			]
		}
	}`, inboundsJSON, extraRuleJSON)
}

func pickFreeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve local port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestStartPrimaryCustomFullConfigWithMixedInbound(t *testing.T) {
	port := pickFreeLocalPort(t)
	inbounds := fmt.Sprintf(`[
		{
			"tag": "socks",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "mixed",
			"settings": {
				"udp": true,
				"userLevel": 8
			},
			"sniffing": {
				"destOverride": ["http", "tls", "quic"],
				"enabled": true
			}
		}
	]`, port)
	cfg := customFullConfigJSON(inbounds, "")
	inst, tracker, err := StartPrimary(cfg, true, nil)
	if err != nil {
		t.Fatalf("StartPrimary failed: %v", err)
	}
	defer func() {
		if tracker != nil {
			_ = tracker.Close()
		}
		_ = inst.Close()
	}()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("expected mixed inbound to accept TCP on 127.0.0.1:%d, got: %v", port, err)
	}
	_ = conn.Close()
}

func TestCustomFullConfigTunDnsRouting(t *testing.T) {
	inbounds := `[
		{
			"tag": "socks",
			"listen": "127.0.0.1",
			"port": 2080,
			"protocol": "mixed",
			"settings": {
				"udp": true,
				"userLevel": 8
			},
			"sniffing": {
				"destOverride": ["http", "tls", "quic"],
				"enabled": true
			}
		},
		{
			"tag": "tun-in",
			"protocol": "tun",
			"settings": {
				"name": "throne-tun",
				"mtu": 1500,
				"gateway": ["172.19.0.1/30"],
				"dns": ["172.19.0.2"],
				"autoSystemRoutingTable": ["0.0.0.0/0"],
				"autoSystemDnsToGateway": true,
				"userLevel": 8
			},
			"sniffing": {
				"destOverride": ["http", "tls", "quic"],
				"enabled": true
			}
		}
	]`
	tunDnsRule := `{
		"type": "field",
		"inboundTag": ["tun-in"],
		"port": "53",
		"outboundTag": "dns-out"
	},`
	cfg := customFullConfigJSON(inbounds, tunDnsRule)

	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig failed: %v", err)
	}
	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed: %v", err)
	}
	defer func() { _ = inst.Close() }()

	dnsFeature, ok := inst.DNS.(*appdns.DNS)
	if !ok {
		t.Fatalf("expected *appdns.DNS, got %T", inst.DNS)
	}
	if dnsFeature.MayUseSystemResolver() {
		t.Fatal("expected MayUseSystemResolver() to be false for custom full config with TUN")
	}

	tunCtx := session.ContextWithInbound(inst.Ctx, &session.Inbound{
		Name:   "tun",
		Tag:    "tun-in",
		Source: xnet.UDPDestination(xnet.IPAddress([]byte{172, 19, 0, 1}), 49152),
	})
	tunCtx = session.ContextWithOutbounds(tunCtx, []*session.Outbound{{
		Target: xnet.UDPDestination(xnet.IPAddress([]byte{172, 19, 0, 2}), 53),
	}})
	route, err := inst.Router.PickRoute(routingsession.AsRoutingContext(tunCtx))
	if err != nil {
		t.Fatalf("PickRoute for tun-in DNS failed: %v", err)
	}
	if got := route.GetOutboundTag(); got != "dns-out" {
		t.Fatalf("expected tun-in query to 172.19.0.2:53 to route to dns-out, got %q", got)
	}

	cfCtx := session.ContextWithInbound(inst.Ctx, &session.Inbound{
		Name:   "mixed",
		Tag:    "socks",
		Source: xnet.UDPDestination(xnet.IPAddress([]byte{127, 0, 0, 1}), 49152),
	})
	cfCtx = session.ContextWithOutbounds(cfCtx, []*session.Outbound{{
		Target: xnet.UDPDestination(xnet.IPAddress([]byte{1, 1, 1, 1}), 53),
	}})
	route, err = inst.Router.PickRoute(routingsession.AsRoutingContext(cfCtx))
	if err != nil {
		t.Fatalf("PickRoute for 1.1.1.1:53 failed: %v", err)
	}
	if got := route.GetOutboundTag(); got != "proxy" {
		t.Fatalf("expected query to 1.1.1.1:53 on socks inbound to route to proxy, got %q", got)
	}
}

func TestCheckXrayConfigHysteria2Gecko(t *testing.T) {
	cfg := `{
		"outbounds": [
			{
				"tag": "hys-google-warp",
				"protocol": "hysteria",
				"settings": {
					"version": 2,
					"address": "example.com",
					"port": 27050
				},
				"streamSettings": {
					"network": "hysteria",
					"security": "tls",
					"hysteriaSettings": {
						"version": 2,
						"auth": "pbw7o4r5c66t3n05"
					},
					"tlsSettings": {
						"serverName": "domain.com",
						"alpn": ["h3"],
						"pinnedPeerCertSha256": "99701234563d361f40d6e12555160721fd13c029a33be67ce6e0698892f11655"
					},
					"finalmask": {
						"udp": [
							{
								"type": "salamander",
								"settings": {
									"password": "secretpass",
									"packetSize": "512-1200"
								}
							}
						]
					}
				}
			}
		]
	}`
	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig failed for Hysteria 2 + Gecko: %v", err)
	}
	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed for Hysteria 2 + Gecko: %v", err)
	}
	defer func() { _ = inst.Close() }()
}

func TestCheckXrayConfigHysteria2UdpHopAndQuicParams(t *testing.T) {
	cfg := `{
		"outbounds": [
			{
				"tag": "hys-hop",
				"protocol": "hysteria",
				"settings": {
					"version": 2,
					"address": "example.com",
					"port": 20000
				},
				"streamSettings": {
					"network": "hysteria",
					"security": "tls",
					"hysteriaSettings": {
						"version": 2,
						"auth": "pbw7o4r5c66t3n05",
						"udpIdleTimeout": 60
					},
					"tlsSettings": {
						"serverName": "domain.com",
						"alpn": ["h3"]
					},
					"finalmask": {
						"udp": [
							{
								"type": "udphop",
								"settings": {
									"mode": "intervalremote",
									"interval": "15-30",
									"remotePorts": "20000-30000,40000"
								}
							},
							{
								"type": "salamander",
								"settings": {
									"password": "secretpass",
									"packetSize": "512-1200"
								}
							}
						],
						"quicParams": {
							"brutalUp": "50 mbps",
							"brutalDown": "100 mbps",
							"bbrProfile": "aggressive",
							"disableChromeParrot": true
						}
					}
				}
			}
		]
	}`
	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig failed for Hysteria 2 + udphop + quicParams: %v", err)
	}
	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed for Hysteria 2 + udphop + quicParams: %v", err)
	}
	defer func() { _ = inst.Close() }()
}

func TestProcessBypassRoutingRule(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	procName := filepath.Base(exe)
	procDir := filepath.Dir(exe) + "/"

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	doneAccept := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		doneAccept <- conn
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	if server := <-doneAccept; server != nil {
		defer func() { _ = server.Close() }()
	}

	clientAddr := client.LocalAddr().(*net.TCPAddr)
	serverAddr := ln.Addr().(*net.TCPAddr)

	cases := []struct {
		name        string
		processList []string
		wantTag     string
		wantRuleTag string
	}{
		{
			name:        "matches executable basename",
			processList: []string{procName},
			wantTag:     "direct",
			wantRuleTag: "process-bypass",
		},
		{
			name:        "matches exact executable path",
			processList: []string{exe},
			wantTag:     "direct",
			wantRuleTag: "process-bypass",
		},
		{
			name:        "matches parent folder prefix",
			processList: []string{procDir},
			wantTag:     "direct",
			wantRuleTag: "process-bypass",
		},
		{
			name:        "unmatched process falls through to proxy",
			processList: []string{"definitely-not-this-process-name"},
			wantTag:     "proxy",
			wantRuleTag: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procJSON, err := json.Marshal(tc.processList)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			cfg := fmt.Sprintf(`{
				"outbounds": [
					{
						"tag": "proxy",
						"protocol": "vless",
						"settings": {
							"address": "example.com",
							"port": 443,
							"id": "11111111-1111-1111-1111-111111111111",
							"encryption": "none"
						}
					},
					{
						"tag": "direct",
						"protocol": "freedom"
					}
				],
				"routing": {
					"domainStrategy": "IPIfNonMatch",
					"rules": [
						{
							"type": "field",
							"ruleTag": "process-bypass",
							"process": %s,
							"outboundTag": "direct"
						},
						{
							"type": "field",
							"network": "tcp,udp",
							"outboundTag": "proxy"
						}
					]
				}
			}`, string(procJSON))

			inst, err := CreateXrayInstance(cfg)
			if err != nil {
				t.Fatalf("CreateXrayInstance: %v", err)
			}
			defer func() { _ = inst.Close() }()

			ctx := session.ContextWithInbound(inst.Ctx, &session.Inbound{
				Tag: "mixed-in",
				Source: xnet.Destination{
					Network: xnet.Network_TCP,
					Address: xnet.IPAddress(clientAddr.IP),
					Port:    xnet.Port(clientAddr.Port),
				},
				Local: xnet.Destination{
					Network: xnet.Network_TCP,
					Address: xnet.IPAddress(serverAddr.IP),
					Port:    xnet.Port(serverAddr.Port),
				},
			})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target:         xnet.TCPDestination(xnet.DomainAddress("example.com"), 443),
				OriginalTarget: xnet.TCPDestination(xnet.DomainAddress("example.com"), 443),
			}})

			route, err := inst.Router.PickRoute(routingsession.AsRoutingContext(ctx))
			if err != nil {
				t.Fatalf("PickRoute: %v", err)
			}
			if got := route.GetOutboundTag(); got != tc.wantTag {
				t.Fatalf("PickRoute outboundTag = %q, want %q", got, tc.wantTag)
			}
			if got := route.GetRuleTag(); got != tc.wantRuleTag {
				t.Fatalf("PickRoute ruleTag = %q, want %q", got, tc.wantRuleTag)
			}
		})
	}
}

func TestTunDnsSecureDefaults(t *testing.T) {
	cfg := `{
		"dns": {
			"queryStrategy": "UseIP",
			"servers": [
				{
					"address": "https+local://1.1.1.1/dns-query",
					"domains": ["full:example.com"],
					"skipFallback": true,
					"finalQuery": true,
					"queryStrategy": "UseIPv4"
				},
				{
					"address": "https+local://1.1.1.1/dns-query",
					"domains": ["domain:direct-only.example"],
					"skipFallback": true,
					"queryStrategy": "UseIPv4"
				},
				{
					"address": "https://1.1.1.1/dns-query",
					"queryStrategy": "UseIPv4"
				},
				{
					"address": "https://8.8.8.8/dns-query",
					"queryStrategy": "UseIPv4"
				}
			]
		},
		"inbounds": [
			{
				"tag": "tun-in",
				"protocol": "tun",
				"settings": {
					"name": "throne-tun",
					"mtu": 1500,
					"gateway": ["172.19.0.1/30"],
					"dns": ["172.19.0.2"],
					"autoSystemRoutingTable": ["0.0.0.0/0"],
					"autoSystemDnsToGateway": true
				}
			}
		],
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {
					"address": "example.com",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				}
			},
			{
				"tag": "direct",
				"protocol": "freedom"
			},
			{
				"tag": "dns-out",
				"protocol": "dns"
			}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				{
					"type": "field",
					"inboundTag": ["tun-in"],
					"port": "53",
					"outboundTag": "dns-out"
				},
				{
					"type": "field",
					"network": "tcp,udp",
					"outboundTag": "proxy"
				}
			]
		}
	}`
	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig failed: %v", err)
	}
	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed: %v", err)
	}
	defer func() { _ = inst.Close() }()

	dnsFeature, ok := inst.DNS.(*appdns.DNS)
	if !ok {
		t.Fatalf("expected *appdns.DNS, got %T", inst.DNS)
	}
	if dnsFeature.MayUseSystemResolver() {
		t.Fatal("expected MayUseSystemResolver() to be false for DoH/+local TUN DNS config")
	}

	tunCtx := session.ContextWithInbound(inst.Ctx, &session.Inbound{
		Name:   "tun",
		Tag:    "tun-in",
		Source: xnet.UDPDestination(xnet.IPAddress([]byte{172, 19, 0, 1}), 49152),
	})
	tunCtx = session.ContextWithOutbounds(tunCtx, []*session.Outbound{{
		Target: xnet.UDPDestination(xnet.IPAddress([]byte{172, 19, 0, 2}), 53),
	}})
	route, err := inst.Router.PickRoute(routingsession.AsRoutingContext(tunCtx))
	if err != nil {
		t.Fatalf("PickRoute for tun-in DNS failed: %v", err)
	}
	if got := route.GetOutboundTag(); got != "dns-out" {
		t.Fatalf("expected tun-in port 53 to route to dns-out, got %q", got)
	}
}

func startStubUDPDNSServer(t *testing.T, replyIP [4]byte, hits *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			hdr, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}
			hits.Add(1)
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionAvailable: true,
				RecursionDesired:   hdr.RecursionDesired,
				RCode:              dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = b.AResource(
					dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.AResource{A: replyIP},
				)
			}
			if resp, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestTunDnsScopedDirectDoesNotLeakUnmatchedDomains(t *testing.T) {
	var directHits, remoteHits atomic.Int32
	directAddr := startStubUDPDNSServer(t, [4]byte{10, 20, 30, 40}, &directHits)
	remoteAddr := startStubUDPDNSServer(t, [4]byte{93, 184, 216, 34}, &remoteHits)

	cfg := fmt.Sprintf(`{
		"dns": {
			"queryStrategy": "UseIPv4",
			"servers": [
				{
					"address": "udp+local://%s",
					"domains": ["domain:direct.test"],
					"skipFallback": true
				},
				"udp+local://%s"
			]
		},
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"}
		]
	}`, directAddr, remoteAddr)

	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance: %v", err)
	}
	defer func() { _ = inst.Close() }()

	ips, _, err := inst.DNS.LookupIP(inst.Ctx, "unmatched.example", dnstypes.IPOption{IPv4Enable: true, IPv6Enable: false})
	if err != nil {
		t.Fatalf("LookupIP(unmatched.example): %v", err)
	}
	if len(ips) == 0 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unmatched.example resolved to %v, want 93.184.216.34", ips)
	}
	if got := directHits.Load(); got != 0 {
		t.Fatalf("DNS leak: scoped direct DNS server received %d queries for unmatched domain", got)
	}
	if remoteHits.Load() == 0 {
		t.Fatal("expected remote DNS server to handle unmatched.example")
	}

	directIPs, _, err := inst.DNS.LookupIP(inst.Ctx, "app.direct.test", dnstypes.IPOption{IPv4Enable: true, IPv6Enable: false})
	if err != nil {
		t.Fatalf("LookupIP(app.direct.test): %v", err)
	}
	if len(directIPs) == 0 || directIPs[0].String() != "10.20.30.40" {
		t.Fatalf("app.direct.test resolved to %v, want 10.20.30.40", directIPs)
	}
	if directHits.Load() == 0 {
		t.Fatal("expected scoped direct DNS server to handle app.direct.test")
	}
}

func TestTunFakeDnsDelegation(t *testing.T) {
	var bootstrapHits, directHits, remoteHits atomic.Int32
	bootstrapAddr := startStubUDPDNSServer(t, [4]byte{203, 0, 113, 10}, &bootstrapHits)
	directAddr := startStubUDPDNSServer(t, [4]byte{10, 20, 30, 40}, &directHits)
	remoteAddr := startStubUDPDNSServer(t, [4]byte{93, 184, 216, 34}, &remoteHits)

	cfg := fmt.Sprintf(`{
		"fakedns": [
			{"ipPool": "198.18.0.0/15", "poolSize": 65535}
		],
		"dns": {
			"queryStrategy": "UseIPv4",
			"servers": [
				{
					"address": "udp+local://%s",
					"domains": ["full:proxy-host.example"],
					"skipFallback": true,
					"finalQuery": true
				},
				{
					"address": "udp+local://%s",
					"domains": ["domain:direct.test"],
					"skipFallback": true
				},
				"fakedns",
				"udp+local://%s"
			]
		},
		"inbounds": [
			{
				"tag": "tun-in",
				"protocol": "tun",
				"settings": {
					"name": "throne-tun",
					"mtu": 1500,
					"gateway": ["172.19.0.1/30"],
					"dns": ["172.19.0.2"],
					"autoSystemRoutingTable": ["0.0.0.0/0"],
					"autoSystemDnsToGateway": true
				},
				"sniffing": {
					"enabled": true,
					"destOverride": ["fakedns", "http", "tls", "quic"],
					"routeOnly": false
				}
			}
		],
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {
					"address": "proxy-host.example",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				},
				"streamSettings": {
					"sockopt": {
						"domainStrategy": "UseIP"
					}
				}
			},
			{
				"tag": "direct",
				"protocol": "freedom",
				"settings": {
					"domainStrategy": "UseIPv4"
				},
				"streamSettings": {
					"sockopt": {
						"domainStrategy": "UseIPv4"
					}
				}
			},
			{
				"tag": "dns-out",
				"protocol": "dns"
			}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				{
					"type": "field",
					"inboundTag": ["tun-in"],
					"port": "53",
					"outboundTag": "dns-out"
				},
				{
					"type": "field",
					"network": "tcp,udp",
					"outboundTag": "proxy"
				}
			]
		}
	}`, bootstrapAddr, directAddr, remoteAddr)

	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig failed: %v", err)
	}
	inst, err := CreateXrayInstance(cfg)
	if err != nil {
		t.Fatalf("CreateXrayInstance failed: %v", err)
	}
	defer func() { _ = inst.Close() }()
	if starter, ok := inst.FakeDNS.(interface{ Start() error }); ok {
		if err := starter.Start(); err != nil {
			t.Fatalf("FakeDNS.Start failed: %v", err)
		}
	}

	dnsFeature, ok := inst.DNS.(*appdns.DNS)
	if !ok {
		t.Fatalf("expected *appdns.DNS, got %T", inst.DNS)
	}
	if dnsFeature.MayUseSystemResolver() {
		t.Fatal("expected MayUseSystemResolver() to be false with FakeDNS")
	}

	// 1. Proxied domain queried via dns-out (FakeEnable: true) gets a FakeIP in 198.18.0.0/15 with 0 upstream queries.
	fakeIPs, _, err := inst.DNS.LookupIP(inst.Ctx, "remote.example", dnstypes.IPOption{IPv4Enable: true, FakeEnable: true})
	if err != nil {
		t.Fatalf("LookupIP(remote.example, FakeEnable=true): %v", err)
	}
	if len(fakeIPs) == 0 || !strings.HasPrefix(fakeIPs[0].String(), "198.18.") && !strings.HasPrefix(fakeIPs[0].String(), "198.19.") {
		t.Fatalf("expected FakeIP in 198.18.0.0/15, got %v", fakeIPs)
	}
	if bootstrapHits.Load() != 0 || directHits.Load() != 0 || remoteHits.Load() != 0 {
		t.Fatalf("FakeDNS should not query upstream DNS (bootstrap=%d, direct=%d, remote=%d)",
			bootstrapHits.Load(), directHits.Load(), remoteHits.Load())
	}
	if got := inst.FakeDNS.GetDomainFromFakeDNS(xnet.IPAddress(fakeIPs[0])); got != "remote.example" {
		t.Fatalf("FakeDNS reverse lookup = %q, want %q", got, "remote.example")
	}

	// 2. Real-IP lookup (FakeEnable: false, used by freedom / Process Bypass) skips FakeDNS and uses remoteDNS (no direct leak).
	realIPs, _, err := inst.DNS.LookupIP(inst.Ctx, "remote.example", dnstypes.IPOption{IPv4Enable: true, FakeEnable: false})
	if err != nil {
		t.Fatalf("LookupIP(remote.example, FakeEnable=false): %v", err)
	}
	if len(realIPs) == 0 || realIPs[0].String() != "93.184.216.34" {
		t.Fatalf("expected real IP 93.184.216.34 for FakeEnable=false, got %v", realIPs)
	}
	if directHits.Load() != 0 {
		t.Fatalf("DNS leak: direct DNS received %d queries for remote.example", directHits.Load())
	}

	// 3. Proxy outbound server domain resolves via bootstrap server even with FakeEnable: false.
	bootIPs, _, err := inst.DNS.LookupIP(inst.Ctx, "proxy-host.example", dnstypes.IPOption{IPv4Enable: true, FakeEnable: false})
	if err != nil {
		t.Fatalf("LookupIP(proxy-host.example): %v", err)
	}
	if len(bootIPs) == 0 || bootIPs[0].String() != "203.0.113.10" {
		t.Fatalf("expected bootstrap IP 203.0.113.10, got %v", bootIPs)
	}

	// 4. Direct-routed domain gets a real IP directly from directDNS (even with FakeEnable: true).
	dirIPs, _, err := inst.DNS.LookupIP(inst.Ctx, "app.direct.test", dnstypes.IPOption{IPv4Enable: true, FakeEnable: true})
	if err != nil {
		t.Fatalf("LookupIP(app.direct.test, FakeEnable=true): %v", err)
	}
	if len(dirIPs) == 0 || dirIPs[0].String() != "10.20.30.40" {
		t.Fatalf("expected direct IP 10.20.30.40, got %v", dirIPs)
	}
}

func TestWireGuardAetherNoizeFinalmask(t *testing.T) {
	// Valid 32-byte base64 WireGuard keys (dummy test values).
	const (
		secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		publicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	)

	presets := map[string]struct {
		i1Exp       string
		wantI1Bytes int
		extraItems  string
	}{
		"light": {
			i1Exp:       `<b 0d0a0d0a><t><r 8><b 2120220800000000000000560000003a0000001401010004030000080100000c00000000><b 0d0a0d0a><t><r 26>`,
			wantI1Bytes: 86,
			extraItems:  `{"rand": "48-190", "delay": "3"}, {"type": "exp", "packet": "<rc 24-48>", "delay": "6"}`,
		},
		"balanced": {
			i1Exp:       `<b 0d0a0d0a><t><r 8><b 21202208000000000000005a0000003e0000001401010004030000080100000c00000000><b 0d0a0d0a><t><rc 30>`,
			wantI1Bytes: 90,
			extraItems:  `{"rand": "64-256", "delay": "2"}, {"type": "exp", "packet": "<b 504f5354><rd 10-20><rc 20-30>", "delay": "1"}, {"type": "exp", "packet": "<r 30-50>", "delay": "9"}`,
		},
		"firewall": {
			i1Exp:       `<b 0d0a0d0a><t><r 8><b 21202208000000000000005e000000420000001401010004030000080100000c00000000><b 0d0a0d0a><t><rc 34>`,
			wantI1Bytes: 94,
			extraItems:  `{"rand": "64-300", "delay": "2"}, {"type": "exp", "packet": "<b 504f5354><c><rd 12-24><rc 24-36>", "delay": "1"}, {"type": "exp", "packet": "<b 474554><r 30-50>", "delay": "11"}`,
		},
		"gfw": {
			i1Exp:       `<b 16030100><c><r 8><b 2120220800000000000000780000005c0000001401010004030000080100000c00000000><b 16030100><c><rc 60>`,
			wantI1Bytes: 120,
			extraItems:  `{"rand": "96-420", "delay": "1"}, {"type": "exp", "packet": "<b 0d0a0d0a><t><rd 20-40><rc 36-60>", "delay": "1"}, {"type": "exp", "packet": "<b 474554202f20485454502f312e31><rc 40-64>", "delay": "1"}, {"type": "exp", "packet": "<b 504f5354><c><r 64-110>", "delay": "1"}, {"type": "exp", "packet": "<rd 24-48><rc 32-56>", "delay": "17"}`,
		},
		"aggressive": {
			i1Exp:       `<b 0d0a0d0a><t><r 8><b 212022080000000000000070000000540000001401010004030000080100000c00000000><b 0d0a0d0a><t><rc 52>`,
			wantI1Bytes: 112,
			extraItems:  `{"rand": "80-384", "delay": "1"}, {"type": "exp", "packet": "<b 504f5354><t><rd 15-30><rc 30-50>", "delay": "1"}, {"type": "exp", "packet": "<b 474554><rc 40-60>", "delay": "1"}, {"type": "exp", "packet": "<r 60-100>", "delay": "1"}, {"type": "exp", "packet": "<c><rd 20-40>", "delay": "13"}`,
		},
	}

	for name, tc := range presets {
		t.Run(name, func(t *testing.T) {
			cfg := fmt.Sprintf(`{
				"outbounds": [
					{
						"tag": "proxy",
						"protocol": "wireguard",
						"settings": {
							"secretKey": %q,
							"address": ["10.66.66.2/32"],
							"mtu": 1420,
							"noKernelTun": true,
							"peers": [
								{
									"endpoint": "198.51.100.1:51820",
									"publicKey": %q,
									"keepAlive": 25
								}
							]
						},
						"streamSettings": {
							"finalmask": {
								"udp": [
									{
										"type": "noise",
										"settings": {
											"reset": "4",
											"noise": [
												{"type": "exp", "packet": %q, "delay": "5"},
												%s
											]
										}
									}
								]
							}
						}
					}
				]
			}`, secretKey, publicKey, tc.i1Exp, tc.extraItems)

			if err := CheckXrayConfig(cfg); err != nil {
				t.Fatalf("CheckXrayConfig(%s) failed: %v", name, err)
			}
			inst, err := CreateXrayInstance(cfg)
			if err != nil {
				t.Fatalf("CreateXrayInstance(%s) failed: %v", name, err)
			}
			_ = inst.Close()

			// Verify the built noise mask emits an IKEv2 packet whose embedded total_length
			// and sa_payload_length match the actual packet size.
			parsed, err := buildConfig(cfg)
			if err != nil {
				t.Fatalf("buildConfig(%s) failed: %v", name, err)
			}
			senderRaw, err := parsed.Outbound[0].SenderSettings.GetInstance()
			if err != nil {
				t.Fatalf("SenderSettings.GetInstance(%s): %v", name, err)
			}
			sender := senderRaw.(*proxyman.SenderConfig)
			if sender.StreamSettings == nil || len(sender.StreamSettings.Udpmasks) != 1 {
				t.Fatalf("expected 1 UDP mask for %s", name)
			}
			maskRaw, err := sender.StreamSettings.Udpmasks[0].GetInstance()
			if err != nil {
				t.Fatalf("Udpmasks[0].GetInstance(%s): %v", name, err)
			}
			noiseCfg := maskRaw.(*noise.Config)

			serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("ListenPacket server: %v", err)
			}
			defer serverConn.Close()
			clientRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("ListenPacket client: %v", err)
			}
			defer clientRaw.Close()

			wrapped, err := noise.NewConnClient(noiseCfg, clientRaw)
			if err != nil {
				t.Fatalf("noise.NewConnClient(%s): %v", name, err)
			}
			if _, err := wrapped.WriteTo([]byte("wg-handshake-placeholder"), serverConn.LocalAddr()); err != nil {
				t.Fatalf("wrapped.WriteTo(%s): %v", name, err)
			}

			_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 2048)
			n, _, err := serverConn.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom i1(%s): %v", name, err)
			}
			if n != tc.wantI1Bytes {
				t.Fatalf("%s i1 packet len = %d, want %d", name, n, tc.wantI1Bytes)
			}
			if gotTotal := int(binary.BigEndian.Uint32(buf[24:28])); gotTotal != n {
				t.Fatalf("%s IKEv2 total_length = %d, want %d", name, gotTotal, n)
			}
			if gotSA := int(binary.BigEndian.Uint16(buf[30:32])); gotSA != n-28 {
				t.Fatalf("%s IKEv2 sa_payload_length = %d, want %d", name, gotSA, n-28)
			}
		})
	}
}

func deriveWGPub(t *testing.T, privB64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(raw) != 32 {
		t.Fatalf("bad private key %q: %v", privB64, err)
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func TestWireGuardSalamanderWithAetherNoizeEndToEnd(t *testing.T) {
	// Precomputed valid Curve25519 keypairs (RFC 7748 test vectors / fixed test keys).
	const (
		serverPriv = "wN6V0kG3f3kG3f3kG3f3kG3f3kG3f3kG3f3kG3f3kFk="
		clientPriv = "oN6V0kG3f3kG3f3kG3f3kG3f3kG3f3kG3f3kG3f3kFk="
		password   = "g8tm9g2pf2hwyf14"
	)

	// Start a local TCP echo server that the WireGuard server routes traffic to.
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				if n, err := conn.Read(buf); err == nil && n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	// Derive matching public keys using Go stdlib crypto/ecdh via Xray's wireguard curve.
	serverPub := deriveWGPub(t, serverPriv)
	clientPub := deriveWGPub(t, clientPriv)

	noiseMask := `{
		"type": "noise",
		"settings": {
			"reset": "4",
			"noise": [
				{"type": "exp", "packet": "<b 0d0a0d0a><t><r 8><b 21202208000000000000005a0000003e0000001401010004030000080100000c00000000><b 0d0a0d0a><t><rc 30>", "delay": "5"},
				{"rand": "64-256", "delay": "2"},
				{"type": "exp", "packet": "<b 504f5354><rd 10-20><rc 20-30>", "delay": "2"},
				{"type": "exp", "packet": "<r 30-50>", "delay": "15"}
			]
		}
	}`
	udpHopMask := `{"type": "udphop", "settings": {"mode": "intervalLocal", "interval": "15-25"}}`

	for _, tc := range []struct {
		name           string
		serverMasks    string
		clientMasks    string
	}{
		{
			name:        "server-salamander_client-salamander+noise",
			serverMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}]`, password),
			clientMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}, %s]`, password, noiseMask),
		},
		{
			name:        "server-salamander_client-salamander+noise+udphop",
			serverMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}]`, password),
			clientMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}, %s, %s]`, password, noiseMask, udpHopMask),
		},
		{
			name:        "both-salamander+noise",
			serverMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}, %s]`, password, noiseMask),
			clientMasks: fmt.Sprintf(`[{"type":"salamander","settings":{"password":%q}}, %s]`, password, noiseMask),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Reserve ephemeral UDP port for WG server and TCP port for client SOCKS inbound.
			udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("reserve udp port: %v", err)
			}
			wgPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
			_ = udpProbe.Close()

			tcpProbe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("reserve tcp port: %v", err)
			}
			socksPort := tcpProbe.Addr().(*net.TCPAddr).Port
			_ = tcpProbe.Close()

			serverCfg := fmt.Sprintf(`{
				"inbounds": [{
					"listen": "127.0.0.1",
					"port": %d,
					"protocol": "wireguard",
					"tag": "wg-in",
					"settings": {
						"mtu": 1280,
						"secretKey": %q,
						"address": ["10.0.0.1/24"],
						"peers": [{
							"publicKey": %q,
							"allowedIPs": ["10.0.0.2/32"]
						}]
					},
					"streamSettings": {
						"security": "none",
						"finalmask": { "udp": %s }
					}
				}],
				"outbounds": [{
					"protocol": "freedom",
					"tag": "direct",
					"settings": {
						"redirect": "127.0.0.1:%d",
						"firewall": [{"action": "allow"}]
					}
				}]
			}`, wgPort, serverPriv, clientPub, tc.serverMasks, echoLn.Addr().(*net.TCPAddr).Port)

			serverInst, err := StartInstance(serverCfg, nil)
			if err != nil {
				t.Fatalf("StartInstance(server): %v", err)
			}
			defer func() { _ = serverInst.Close() }()

			clientCfg := fmt.Sprintf(`{
				"inbounds": [{
					"listen": "127.0.0.1",
					"port": %d,
					"protocol": "dokodemo-door",
					"settings": {
						"address": "192.0.2.1",
						"port": 80,
						"network": "tcp"
					}
				}],
				"outbounds": [{
					"tag": "proxy",
					"protocol": "wireguard",
					"settings": {
						"mtu": 1280,
						"noKernelTun": true,
						"secretKey": %q,
						"address": ["10.0.0.2/32"],
						"peers": [{
							"endpoint": "127.0.0.1:%d",
							"publicKey": %q,
							"keepAlive": 5
						}]
					},
					"streamSettings": {
						"finalmask": { "udp": %s }
					}
				}]
			}`, socksPort, clientPriv, wgPort, serverPub, tc.clientMasks)

			clientInst, err := StartInstance(clientCfg, nil)
			if err != nil {
				t.Fatalf("StartInstance(client): %v", err)
			}
			defer func() { _ = clientInst.Close() }()

			conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", socksPort), 5*time.Second)
			if err != nil {
				t.Fatalf("dial client inbound: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			want := "hello-salamander-aethernoize"
			if _, err := conn.Write([]byte(want)); err != nil {
				t.Fatalf("write: %v", err)
			}
			reply := make([]byte, len(want))
			if _, err := conn.Read(reply); err != nil {
				t.Fatalf("read: %v", err)
			}
			if string(reply) != want {
				t.Fatalf("echo = %q, want %q", string(reply), want)
			}
		})
	}
}

func TestTuneUDPSocketBuffersAndPolicyBufferSize(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()

	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	tuneUDPSocketBuffers(raw)

	cfg := `{
		"policy": {
			"levels": {
				"0": { "bufferSize": 2048 }
			},
			"system": {
				"statsOutboundUplink": true,
				"statsOutboundDownlink": true
			}
		},
		"outbounds": [{"protocol": "freedom", "tag": "direct"}]
	}`
	if err := CheckXrayConfig(cfg); err != nil {
		t.Fatalf("CheckXrayConfig(policy bufferSize): %v", err)
	}
}

