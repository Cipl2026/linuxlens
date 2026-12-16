//go:build !linux

package monitor

func diskUsage(string) (Disk, bool) { return Disk{}, false }
