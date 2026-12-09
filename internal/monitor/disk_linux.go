package monitor

import "syscall"

func diskUsage(path string) (Disk, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return Disk{}, false
	}
	return Disk{path, st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize)}, true
}
