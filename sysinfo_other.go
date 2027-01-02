//go:build !linux && !windows

package main

import "runtime"

func collectPlatformSysStats(_ bool) SysStats {
	return SysStats{OSName: runtime.GOOS + " (" + runtime.GOARCH + ")"}
}
