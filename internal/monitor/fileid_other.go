//go:build !linux

package monitor

import "os"

func fileID(os.FileInfo) (uint64, uint64, bool) { return 0, 0, false }
