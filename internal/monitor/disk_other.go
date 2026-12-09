//go:build !linux

package monitor

func diskUsage(path string) (Disk, bool) { return Disk{}, false }
