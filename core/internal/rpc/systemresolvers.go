package rpc

import (
	"net/netip"
	"os"
	"slices"
	"strings"
)

func usableResolver(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.Zone() != "" {
		return false
	}
	return !addr.Is6() || addr.As16()[0] != 0xfe || addr.As16()[1]&0xc0 != 0xc0
}

// systemResolvers returns the physical network's DNS resolvers, excluding invalid/loopback addresses.
func systemResolvers() []netip.Addr {
	servers := resolvConfServers("/etc/resolv.conf")
	resolvers := make([]netip.Addr, 0, len(servers))
	for _, server := range servers {
		server = server.Unmap()
		if !usableResolver(server) || slices.Contains(resolvers, server) {
			continue
		}
		resolvers = append(resolvers, server)
	}
	return resolvers
}

func resolvConfServers(path string) []netip.Addr {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if addr, err := netip.ParseAddr(fields[1]); err == nil {
				out = append(out, addr)
			}
		}
	}
	return out
}
