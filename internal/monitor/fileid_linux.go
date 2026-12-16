//go:build linux

package monitor

import (
	"os"
	"syscall"
)

func fileID(info os.FileInfo) (uint64, uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true //nolint:unconvert // field widths differ by architecture
}
