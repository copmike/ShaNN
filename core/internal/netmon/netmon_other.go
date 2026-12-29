//go:build !linux

package netmon

func (m *Monitor) run() {}

func detectDefaultInterface(excluded string) *Interface { return nil }
