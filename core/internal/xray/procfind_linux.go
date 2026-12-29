//go:build linux

package xray

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily  = 20
	nlmsgHdrSize      = 16
	inetDiagReqV2Size = 56
	inetDiagMsgSize   = 72
	tcpAllStates      = ^uint32(0)
	diagTimeoutMs     = 200
	maxRecentPIDs     = 16
	maxInodeCache     = 512
	inodeCacheTTL     = 10 * time.Second
)

type inodeCacheEntry struct {
	name string
	path string
	at   time.Time
}

type processResolver struct {
	mu         sync.Mutex
	recentPIDs []int
	inodeCache map[uint32]inodeCacheEntry
}

func newProcessResolver() *processResolver {
	return &processResolver{
		inodeCache: make(map[uint32]inodeCacheEntry),
	}
}

func (r *processResolver) resolveInbound(in *session.Inbound, dest xnet.Destination) (name, path string) {
	if r == nil || in == nil || !in.Source.IsValid() || in.Source.Address == nil || !in.Source.Address.Family().IsIP() || in.Source.Port == 0 {
		return "", ""
	}
	netType := in.Source.Network
	if netType != xnet.Network_TCP && netType != xnet.Network_UDP {
		netType = dest.Network
	}
	var proto uint8
	switch netType {
	case xnet.Network_TCP:
		proto = unix.IPPROTO_TCP
	case xnet.Network_UDP:
		proto = unix.IPPROTO_UDP
	default:
		return "", ""
	}

	srcAddr, ok := addrFromXray(in.Source.Address)
	if !ok {
		return "", ""
	}
	srcPort := uint16(in.Source.Port)

	var dstAddr netip.Addr
	var dstPort uint16
	if in.Local.IsValid() && in.Local.Address != nil && in.Local.Address.Family().IsIP() && in.Local.Port > 0 {
		if a, ok := addrFromXray(in.Local.Address); ok {
			dstAddr = a
			dstPort = uint16(in.Local.Port)
		}
	} else if dest.IsValid() && dest.Address != nil && dest.Address.Family().IsIP() && dest.Port > 0 {
		if a, ok := addrFromXray(dest.Address); ok {
			dstAddr = a
			dstPort = uint16(dest.Port)
		}
	}

	inode, uid, found := findSocketInode(proto, srcAddr, srcPort, dstAddr, dstPort)
	if !found || inode == 0 {
		return "", ""
	}
	return r.lookupInode(inode, uid)
}

func addrFromXray(addr xnet.Address) (netip.Addr, bool) {
	if addr == nil || !addr.Family().IsIP() {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(addr.IP())
	if !ok {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func isNetlinkFallbackErr(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.EPROTONOSUPPORT) ||
		errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func findSocketInode(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) (inode uint32, uid uint32, ok bool) {
	inode, uid, ok, err := findSocketInodeNetlink(proto, srcAddr, srcPort, dstAddr, dstPort)
	if ok {
		return inode, uid, true
	}
	if err != nil && isNetlinkFallbackErr(err) {
		return findSocketInodeProc(proto, srcAddr, srcPort, dstAddr, dstPort)
	}
	return 0, 0, false
}

type sockDiagMatch struct {
	score int
	inode uint32
	uid   uint32
}

func matchSocketCandidate(msgSrc, msgDst netip.Addr, msgSport, msgDport uint16, msgInode uint32, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int {
	if msgInode == 0 || msgSport != srcPort {
		return 0
	}
	msgSrc = msgSrc.Unmap()
	msgDst = msgDst.Unmap()
	if msgSrc != srcAddr && !msgSrc.IsUnspecified() {
		return 0
	}
	if msgDport != 0 && (dstPort == 0 || msgDport != dstPort) {
		return 0
	}
	if !msgDst.IsUnspecified() && (!dstAddr.IsValid() || msgDst != dstAddr) {
		return 0
	}
	if msgSrc == srcAddr && dstAddr.IsValid() && dstPort != 0 && msgDst == dstAddr && msgDport == dstPort {
		return 3
	}
	if msgSrc == srcAddr {
		return 2
	}
	return 1
}

func findSocketInodeNetlink(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) (uint32, uint32, bool, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		return 0, 0, false, err
	}
	defer unix.Close(fd)

	tv := unix.Timeval{Usec: diagTimeoutMs * 1000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	tryExact := func(family uint8, sAddr, dAddr netip.Addr) (uint32, uint32, bool, error) {
		msg, err := queryInetDiagExact(fd, family, proto, sAddr, srcPort, dAddr, dstPort)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return 0, 0, false, nil
			}
			return 0, 0, false, err
		}
		if msg == nil || msg.inode == 0 {
			return 0, 0, false, nil
		}
		return msg.inode, msg.uid, true, nil
	}

	if proto == unix.IPPROTO_TCP {
		if !dstAddr.IsValid() || dstPort == 0 {
			return 0, 0, false, nil
		}
		if srcAddr.Is4() && dstAddr.Is4() {
			if inode, uid, found, err := tryExact(unix.AF_INET, srcAddr, dstAddr); found || err != nil {
				return inode, uid, found, err
			}
			// Dual-stack AF_INET6 socket talking to IPv4 peer.
			return tryExact(unix.AF_INET6, netip.AddrFrom16(srcAddr.As16()), netip.AddrFrom16(dstAddr.As16()))
		}
		return tryExact(unix.AF_INET6, netip.AddrFrom16(srcAddr.As16()), netip.AddrFrom16(dstAddr.As16()))
	}

	// UDP: try exact lookup first for connected sockets.
	if dstAddr.IsValid() && dstPort != 0 {
		if srcAddr.Is4() && dstAddr.Is4() {
			if inode, uid, found, err := tryExact(unix.AF_INET, srcAddr, dstAddr); found {
				return inode, uid, true, nil
			} else if err != nil && isNetlinkFallbackErr(err) {
				return 0, 0, false, err
			}
			if inode, uid, found, err := tryExact(unix.AF_INET6, netip.AddrFrom16(srcAddr.As16()), netip.AddrFrom16(dstAddr.As16())); found {
				return inode, uid, true, nil
			} else if err != nil && isNetlinkFallbackErr(err) {
				return 0, 0, false, err
			}
		} else {
			if inode, uid, found, err := tryExact(unix.AF_INET6, netip.AddrFrom16(srcAddr.As16()), netip.AddrFrom16(dstAddr.As16())); found {
				return inode, uid, true, nil
			} else if err != nil && isNetlinkFallbackErr(err) {
				return 0, 0, false, err
			}
		}
	}

	// UDP dump fallback for unconnected sockets.
	families := []uint8{unix.AF_INET6}
	if srcAddr.Is4() {
		families = []uint8{unix.AF_INET, unix.AF_INET6}
	}
	var best sockDiagMatch
	for _, fam := range families {
		msgs, err := queryInetDiagDump(fd, fam, proto)
		if err != nil {
			if isNetlinkFallbackErr(err) {
				return 0, 0, false, err
			}
			continue
		}
		for _, m := range msgs {
			score := matchSocketCandidate(m.src, m.dst, m.sport, m.dport, m.inode, srcAddr, srcPort, dstAddr, dstPort)
			if score > best.score {
				best = sockDiagMatch{score: score, inode: m.inode, uid: m.uid}
				if score == 3 {
					return best.inode, best.uid, true, nil
				}
			}
		}
	}
	if best.score > 0 {
		return best.inode, best.uid, true, nil
	}
	return 0, 0, false, nil
}

type inetDiagInfo struct {
	src   netip.Addr
	dst   netip.Addr
	sport uint16
	dport uint16
	uid   uint32
	inode uint32
}

func buildInetDiagReq(family, proto uint8, flags uint16, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) []byte {
	buf := make([]byte, nlmsgHdrSize+inetDiagReqV2Size)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:6], sockDiagByFamily)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], 1)
	binary.NativeEndian.PutUint32(buf[12:16], 0)

	req := buf[nlmsgHdrSize:]
	req[0] = family
	req[1] = proto
	req[2] = 0
	req[3] = 0
	binary.NativeEndian.PutUint32(req[4:8], tcpAllStates)
	binary.BigEndian.PutUint16(req[8:10], srcPort)
	binary.BigEndian.PutUint16(req[10:12], dstPort)
	if srcAddr.IsValid() {
		if family == unix.AF_INET && srcAddr.Is4() {
			a := srcAddr.As4()
			copy(req[12:16], a[:])
		} else {
			a := srcAddr.As16()
			copy(req[12:28], a[:])
		}
	}
	if dstAddr.IsValid() {
		if family == unix.AF_INET && dstAddr.Is4() {
			a := dstAddr.As4()
			copy(req[28:32], a[:])
		} else {
			a := dstAddr.As16()
			copy(req[28:44], a[:])
		}
	}
	// idiag_if = 0 at [44:48]
	binary.NativeEndian.PutUint64(req[48:56], ^uint64(0)) // INET_DIAG_NOCOOKIE
	return buf
}

func parseInetDiagMsg(data []byte) (inetDiagInfo, bool) {
	if len(data) < inetDiagMsgSize {
		return inetDiagInfo{}, false
	}
	fam := data[0]
	info := inetDiagInfo{
		sport: binary.BigEndian.Uint16(data[4:6]),
		dport: binary.BigEndian.Uint16(data[6:8]),
		uid:   binary.NativeEndian.Uint32(data[64:68]),
		inode: binary.NativeEndian.Uint32(data[68:72]),
	}
	switch fam {
	case unix.AF_INET:
		info.src = netip.AddrFrom4([4]byte(data[8:12]))
		info.dst = netip.AddrFrom4([4]byte(data[24:28]))
	case unix.AF_INET6:
		info.src = netip.AddrFrom16([16]byte(data[8:24])).Unmap()
		info.dst = netip.AddrFrom16([16]byte(data[24:40])).Unmap()
	default:
		return inetDiagInfo{}, false
	}
	return info, true
}

func parseNetlinkError(data []byte) error {
	if len(data) < 4 {
		return unix.EINVAL
	}
	code := int32(binary.NativeEndian.Uint32(data[0:4]))
	if code == 0 {
		return nil
	}
	if code < 0 {
		return syscall.Errno(-code)
	}
	return syscall.Errno(code)
}

func queryInetDiagExact(fd int, family, proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) (*inetDiagInfo, error) {
	req := buildInetDiagReq(family, proto, unix.NLM_F_REQUEST, srcAddr, srcPort, dstAddr, dstPort)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return nil, err
	}

	buf := make([]byte, 16*1024)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case unix.NLMSG_ERROR:
			return nil, parseNetlinkError(m.Data)
		case unix.NLMSG_DONE:
			return nil, nil
		case sockDiagByFamily:
			info, ok := parseInetDiagMsg(m.Data)
			if !ok {
				return nil, nil
			}
			return &info, nil
		}
	}
	return nil, nil
}

func queryInetDiagDump(fd int, family, proto uint8) ([]inetDiagInfo, error) {
	req := buildInetDiagReq(family, proto, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, netip.Addr{}, 0, netip.Addr{}, 0)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return nil, err
	}

	buf := make([]byte, 64*1024)
	var out []inetDiagInfo
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if len(out) > 0 && (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK)) {
				return out, nil
			}
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_ERROR:
				if err := parseNetlinkError(m.Data); err != nil {
					return nil, err
				}
				return out, nil
			case unix.NLMSG_DONE:
				return out, nil
			case sockDiagByFamily:
				if info, ok := parseInetDiagMsg(m.Data); ok {
					out = append(out, info)
				}
			}
		}
	}
}

func findSocketInodeProc(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) (uint32, uint32, bool) {
	var files []string
	switch proto {
	case unix.IPPROTO_TCP:
		if srcAddr.Is4() {
			files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
		} else {
			files = []string{"/proc/net/tcp6"}
		}
	case unix.IPPROTO_UDP:
		if srcAddr.Is4() {
			files = []string{"/proc/net/udp", "/proc/net/udp6"}
		} else {
			files = []string{"/proc/net/udp6"}
		}
	default:
		return 0, 0, false
	}

	var best sockDiagMatch
	for _, path := range files {
		isV6 := strings.HasSuffix(path, "6")
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			lAddr, lPort, ok := parseProcAddr(fields[1], isV6)
			if !ok {
				continue
			}
			rAddr, rPort, ok := parseProcAddr(fields[2], isV6)
			if !ok {
				continue
			}
			inodeVal, err := strconv.ParseUint(fields[9], 10, 32)
			if err != nil || inodeVal == 0 {
				continue
			}
			uidVal, err := strconv.ParseUint(fields[7], 10, 32)
			if err != nil {
				continue
			}
			score := matchSocketCandidate(lAddr, rAddr, lPort, rPort, uint32(inodeVal), srcAddr, srcPort, dstAddr, dstPort)
			if score > best.score {
				best = sockDiagMatch{score: score, inode: uint32(inodeVal), uid: uint32(uidVal)}
				if score == 3 {
					_ = f.Close()
					return best.inode, best.uid, true
				}
			}
		}
		_ = f.Close()
	}
	if best.score > 0 {
		return best.inode, best.uid, true
	}
	return 0, 0, false
}

func parseProcAddr(token string, isV6 bool) (netip.Addr, uint16, bool) {
	addrHex, portHex, ok := strings.Cut(token, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isV6 {
		if len(addrHex) != 8 {
			return netip.Addr{}, 0, false
		}
		word, err := strconv.ParseUint(addrHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(word))
		return netip.AddrFrom4(b), uint16(portVal), true
	}
	if len(addrHex) != 32 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := range 4 {
		word, err := strconv.ParseUint(addrHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(word))
	}
	return netip.AddrFrom16(b).Unmap(), uint16(portVal), true
}

func (r *processResolver) lookupInode(inode uint32, uid uint32) (name, path string) {
	now := time.Now()
	r.mu.Lock()
	if entry, ok := r.inodeCache[inode]; ok && now.Sub(entry.at) < inodeCacheTTL {
		r.mu.Unlock()
		return entry.name, entry.path
	}
	recent := make([]int, len(r.recentPIDs))
	copy(recent, r.recentPIDs)
	r.mu.Unlock()

	target := "socket:[" + strconv.FormatUint(uint64(inode), 10) + "]"

	checked := make(map[int]struct{}, len(recent))
	for _, pid := range recent {
		checked[pid] = struct{}{}
		if pidHasSocketInode(pid, target) {
			name, path = readProcessIdentity(pid)
			r.recordMatch(inode, pid, name, path, now)
			return name, path
		}
	}

	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return "", ""
	}
	isRoot := os.Geteuid() == 0
	var sameUID, otherUID []int
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if _, seen := checked[pid]; seen {
			continue
		}
		var st unix.Stat_t
		if err := unix.Stat("/proc/"+d.Name(), &st); err != nil {
			continue
		}
		if st.Uid == uid {
			sameUID = append(sameUID, pid)
		} else if isRoot {
			otherUID = append(otherUID, pid)
		}
	}

	for _, group := range [][]int{sameUID, otherUID} {
		for _, pid := range group {
			if pidHasSocketInode(pid, target) {
				name, path = readProcessIdentity(pid)
				r.recordMatch(inode, pid, name, path, now)
				return name, path
			}
		}
	}
	return "", ""
}

func (r *processResolver) recordMatch(inode uint32, pid int, name, path string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Promote PID to front of MRU list.
	updated := make([]int, 0, min(len(r.recentPIDs)+1, maxRecentPIDs))
	updated = append(updated, pid)
	for _, existing := range r.recentPIDs {
		if existing == pid {
			continue
		}
		if len(updated) >= maxRecentPIDs {
			break
		}
		updated = append(updated, existing)
	}
	r.recentPIDs = updated

	if name == "" && path == "" {
		return
	}
	if len(r.inodeCache) >= maxInodeCache {
		for k, v := range r.inodeCache {
			if now.Sub(v.at) >= inodeCacheTTL {
				delete(r.inodeCache, k)
			}
		}
		if len(r.inodeCache) >= maxInodeCache {
			clear(r.inodeCache)
		}
	}
	r.inodeCache[inode] = inodeCacheEntry{name: name, path: path, at: now}
}

func pidHasSocketInode(pid int, target string) bool {
	fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		link, err := os.Readlink(fdDir + "/" + entry.Name())
		if err == nil && link == target {
			return true
		}
	}
	return false
}

func readProcessIdentity(pid int) (name, path string) {
	pidStr := strconv.Itoa(pid)
	if exe, err := os.Readlink("/proc/" + pidStr + "/exe"); err == nil && exe != "" {
		exe = strings.TrimSuffix(exe, " (deleted)")
		return filepath.Base(exe), exe
	}
	if commBytes, err := os.ReadFile("/proc/" + pidStr + "/comm"); err == nil {
		if comm := strings.TrimSpace(string(commBytes)); comm != "" {
			return comm, ""
		}
	}
	return "", ""
}
