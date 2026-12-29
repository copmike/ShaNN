package netmon

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

type Interface struct {
	Name  string
	Index int
	Addrs []netip.Prefix
}

type Callback func(*Interface)

type Monitor struct {
	mu          sync.Mutex
	nextID      int
	callbacks   map[int]Callback
	current     atomic.Pointer[Interface]
	excluded    atomic.Value // string
	stop        chan struct{}
	stopOnce    sync.Once
}

var (
	startOnce sync.Once
	defaultMon = &Monitor{
		callbacks: make(map[int]Callback),
		stop:      make(chan struct{}),
	}
)

func Start() {
	startOnce.Do(func() {
		defaultMon.refresh()
		go defaultMon.run()
	})
}

func Default() *Monitor {
	return defaultMon
}

func DefaultInterface() *Interface {
	return defaultMon.DefaultInterface()
}

func Subscribe(cb Callback) func() {
	return defaultMon.Subscribe(cb)
}

func SetExcluded(name string) {
	defaultMon.excluded.Store(name)
	defaultMon.refresh()
}

func (m *Monitor) DefaultInterface() *Interface {
	if m == nil {
		return nil
	}
	return m.current.Load()
}

func (m *Monitor) Subscribe(cb Callback) func() {
	m.mu.Lock()
	id := m.nextID
	m.nextID++
	if m.callbacks == nil {
		m.callbacks = make(map[int]Callback)
	}
	m.callbacks[id] = cb
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		delete(m.callbacks, id)
		m.mu.Unlock()
	}
}

func (m *Monitor) Close() {
	m.stopOnce.Do(func() {
		close(m.stop)
	})
}

func (m *Monitor) excludedName() string {
	v, _ := m.excluded.Load().(string)
	return v
}

func (m *Monitor) refresh() {
	next := detectDefaultInterface(m.excludedName())
	prev := m.current.Swap(next)
	if sameInterface(prev, next) {
		return
	}
	m.mu.Lock()
	cbs := make([]Callback, 0, len(m.callbacks))
	for _, cb := range m.callbacks {
		cbs = append(cbs, cb)
	}
	m.mu.Unlock()
	for _, cb := range cbs {
		cb(next)
	}
}

func sameInterface(a, b *Interface) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Name == b.Name && a.Index == b.Index
}

func isIgnoredInterface(iface *net.Interface, excluded string) bool {
	if iface == nil || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
		return true
	}
	if excluded != "" && iface.Name == excluded {
		return true
	}
	lower := strings.ToLower(iface.Name)
	return strings.HasPrefix(lower, "throne-tun") ||
		strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "wintun")
}

func interfaceFromNet(iface *net.Interface) *Interface {
	out := &Interface{Name: iface.Name, Index: iface.Index}
	addrs, err := iface.Addrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
				ones, _ := ipNet.Mask.Size()
				out.Addrs = append(out.Addrs, netip.PrefixFrom(addr.Unmap(), ones))
			}
		}
	}
	return out
}

func InterfaceByName(name string) (*Interface, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return interfaceFromNet(iface), nil
}

func InterfaceByIndex(index int) (*Interface, error) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	return interfaceFromNet(iface), nil
}
