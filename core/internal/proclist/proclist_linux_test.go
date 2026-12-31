//go:build linux

package proclist

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListIncludesCurrentProcess(t *testing.T) {
	entries, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	pid := uint32(os.Getpid())
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	for _, entry := range entries {
		if entry.PID == pid {
			if entry.Path != exe {
				t.Fatalf("current process path = %q, want %q", entry.Path, exe)
			}
			if entry.Name != filepath.Base(exe) {
				t.Fatalf("current process name = %q, want %q", entry.Name, filepath.Base(exe))
			}
			return
		}
	}
	t.Fatalf("current process pid %d not found in %d entries", pid, len(entries))
}
