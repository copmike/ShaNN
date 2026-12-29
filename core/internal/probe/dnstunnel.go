package probe

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// Matches the GUI's DnsTunnelStartupAllowanceMs: a DNS tunnel opens its session over many slow queries.
const (
	DNSTunnelStartupTimeout = 30 * time.Second
	finalMaskMinTimeout     = 10 * time.Second
)

type xrayProbeRoute struct {
	floor, startup time.Duration
}

func (r xrayProbeRoute) either(other xrayProbeRoute) xrayProbeRoute {
	return xrayProbeRoute{floor: max(r.floor, other.floor), startup: max(r.startup, other.startup)}
}

type XrayProbeRoutes map[string]xrayProbeRoute

var (
	routesMu     sync.RWMutex
	instanceMeta = make(map[*core.Instance]XrayProbeRoutes)
)

func RegisterXrayProbeRoutes(inst *core.Instance, routes XrayProbeRoutes) {
	if inst == nil || len(routes) == 0 {
		return
	}
	routesMu.Lock()
	instanceMeta[inst] = routes
	routesMu.Unlock()
}

func UnregisterXrayProbeRoutes(inst *core.Instance) {
	if inst == nil {
		return
	}
	routesMu.Lock()
	delete(instanceMeta, inst)
	routesMu.Unlock()
}

func usesH3(s *conf.StreamConfig) bool {
	return strings.EqualFold(s.Security, "tls") && s.TLSSettings != nil && s.TLSSettings.ALPN != nil &&
		slices.Equal(*s.TLSSettings.ALPN, conf.StringList{"h3"})
}

func maskRoute(mask *conf.FinalMask, udp bool) xrayProbeRoute {
	if mask == nil {
		return xrayProbeRoute{}
	}
	if !udp && (len(mask.Tcp) != 0 || len(mask.Tcp4) != 0 || len(mask.Tcp6) != 0) {
		return xrayProbeRoute{floor: finalMaskMinTimeout}
	}
	if !udp || (len(mask.Udp) == 0 && len(mask.Udp4) == 0 && len(mask.Udp6) == 0) {
		return xrayProbeRoute{}
	}
	for _, list := range [][]conf.Mask{mask.Udp, mask.Udp4, mask.Udp6} {
		if slices.ContainsFunc(list, func(m conf.Mask) bool { return strings.EqualFold(m.Type, "xdns") }) {
			return xrayProbeRoute{floor: finalMaskMinTimeout, startup: DNSTunnelStartupTimeout}
		}
	}
	return xrayProbeRoute{floor: finalMaskMinTimeout}
}

func streamRoute(protocol string, s *conf.StreamConfig) xrayProbeRoute {
	if strings.EqualFold(protocol, "wireguard") {
		return maskRoute(s.FinalMask, true)
	}
	if network := cmp.Or(s.Method, s.Network); network != nil {
		switch strings.ToLower(string(*network)) {
		case "mkcp", "kcp", "hysteria":
			return maskRoute(s.FinalMask, true)
		case "masque":
			udp := true
			if s.TLSSettings != nil && s.TLSSettings.ALPN != nil {
				alpn := *s.TLSSettings.ALPN
				udp = !slices.Contains(alpn, "h2") || slices.Contains(alpn, "h3")
			}
			return maskRoute(s.FinalMask, udp)
		case "xdrive", "xhttp", "splithttp":
			r := maskRoute(s.FinalMask, usesH3(s))
			http := cmp.Or(s.XHTTPSettings, s.SplitHTTPSettings)
			if http == nil || strings.EqualFold(string(*network), "xdrive") {
				return r
			}
			if http.Extra != nil {
				var extra conf.SplitHTTPConfig
				if json.Unmarshal(http.Extra, &extra) != nil {
					return r
				}
				http = &extra
			}
			if d := http.DownloadSettings; d != nil {
				return r.either(maskRoute(d.FinalMask, usesH3(d)))
			}
			return r
		}
	}
	return maskRoute(s.FinalMask, false)
}

// CollectXrayProbeRoutes extracts finalmask/xdns startup allowances per outbound tag directly from an Xray config.
func CollectXrayProbeRoutes(xrayConfig string) XrayProbeRoutes {
	var config struct {
		Outbounds []struct {
			Tag, Protocol  string
			StreamSettings conf.StreamConfig
		}
	}
	if xrayConfig == "" || json.Unmarshal([]byte(xrayConfig), &config) != nil || len(config.Outbounds) == 0 {
		return nil
	}
	byTag := make(map[string]int, len(config.Outbounds))
	hops := make([]xrayProbeRoute, len(config.Outbounds))
	for i, out := range config.Outbounds {
		if out.Tag != "" {
			byTag[out.Tag] = i
		}
		hops[i] = streamRoute(out.Protocol, &out.StreamSettings)
	}
	routes := make(XrayProbeRoutes)
	for i, out := range config.Outbounds {
		if out.Tag == "" {
			continue
		}
		var route xrayProbeRoute
		seen := make(map[int]bool)
		for idx, found := i, true; found && !seen[idx]; {
			seen[idx] = true
			route.floor = max(route.floor, hops[idx].floor)
			route.startup += hops[idx].startup
			socket := config.Outbounds[idx].StreamSettings.SocketSettings
			if socket == nil || socket.DialerProxy == "" {
				break
			}
			idx, found = byTag[socket.DialerProxy]
		}
		if route.floor != 0 || route.startup != 0 {
			routes[out.Tag] = route
		}
	}
	if len(routes) == 0 {
		return nil
	}
	return routes
}

func routeProbeTimeout(inst *core.Instance, tag string, timeout time.Duration) (regular, startup time.Duration) {
	routesMu.RLock()
	routes := instanceMeta[inst]
	routesMu.RUnlock()
	if route, ok := routes[tag]; ok {
		timeout = max(timeout, route.floor)
		startup = route.startup
	}
	return timeout, startup
}
