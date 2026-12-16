//go:build linux

package monitor

import "syscall"

func diskUsage(path string) (Disk, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil || st.Blocks == 0 {
		return Disk{}, false
	}
	bsize := uint64(st.Bsize)
	return Disk{Mount: path, Total: st.Blocks * bsize, Free: st.Bavail * bsize, InodesTotal: st.Files, InodesFree: st.Ffree}, true
}
