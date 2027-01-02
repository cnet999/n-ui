//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")

	winSampleMu sync.Mutex
	winPrevTot  uint64
	winPrevIdle uint64
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type fileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func ftToUint64(ft fileTime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func readWinCPU() (total, idle uint64, ok bool) {
	var idleFT, kernelFT, userFT fileTime
	r, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idleFT)),
		uintptr(unsafe.Pointer(&kernelFT)),
		uintptr(unsafe.Pointer(&userFT)),
	)
	if r == 0 {
		return 0, 0, false
	}
	idle = ftToUint64(idleFT)
	// On Windows, kernelFT includes idleFT.
	total = ftToUint64(kernelFT) + ftToUint64(userFT)
	return total, idle, total > 0
}

func collectPlatformSysStats(initial bool) SysStats {
	var st SysStats
	st.OSName = "Windows (" + runtime.GOARCH + ")"

	winSampleMu.Lock()
	if initial && winPrevTot == 0 {
		if t1, i1, ok := readWinCPU(); ok {
			winPrevTot, winPrevIdle = t1, i1
			time.Sleep(60 * time.Millisecond)
		}
	}
	if t2, i2, ok := readWinCPU(); ok {
		if winPrevTot > 0 && t2 > winPrevTot {
			dt := t2 - winPrevTot
			var di uint64
			if i2 >= winPrevIdle {
				di = i2 - winPrevIdle
			}
			if dt >= di {
				st.CPUPercent = clampPct(float64(dt-di) / float64(dt) * 100)
			}
		}
		winPrevTot, winPrevIdle = t2, i2
	}
	winSampleMu.Unlock()

	var mem memoryStatusEx
	mem.Length = uint32(unsafe.Sizeof(mem))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem))); r != 0 && mem.TotalPhys > 0 {
		st.MemTotal = mem.TotalPhys
		if mem.TotalPhys >= mem.AvailPhys {
			st.MemUsed = mem.TotalPhys - mem.AvailPhys
		}
		st.MemPercent = roundPct(st.MemUsed, st.MemTotal)
		if mem.TotalPageFile > mem.TotalPhys {
			st.SwapTotal = mem.TotalPageFile - mem.TotalPhys
			var pageUsed uint64
			if mem.TotalPageFile >= mem.AvailPageFile {
				pageUsed = mem.TotalPageFile - mem.AvailPageFile
			}
			if pageUsed > st.MemUsed {
				st.SwapUsed = pageUsed - st.MemUsed
				if st.SwapUsed > st.SwapTotal {
					st.SwapUsed = st.SwapTotal
				}
			}
			st.SwapPercent = roundPct(st.SwapUsed, st.SwapTotal)
		}
	}

	wd, err := os.Getwd()
	if err == nil {
		vol := filepath.VolumeName(wd)
		if vol != "" {
			if p, err := syscall.UTF16PtrFromString(vol + `\`); err == nil {
				var avail, total, free uint64
				if r, _, _ := procGetDiskFreeSpaceExW.Call(
					uintptr(unsafe.Pointer(p)),
					uintptr(unsafe.Pointer(&avail)),
					uintptr(unsafe.Pointer(&total)),
					uintptr(unsafe.Pointer(&free)),
				); r != 0 && total > 0 {
					st.DiskTotal = total
					if total >= avail {
						st.DiskUsed = total - avail
					}
					st.DiskPercent = roundPct(st.DiskUsed, st.DiskTotal)
				}
			}
		}
	}

	if r, _, _ := procGetTickCount64.Call(); r > 0 {
		st.OSUptime = uint64(r) / 1000
	}
	return st
}
