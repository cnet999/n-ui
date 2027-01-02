package main

import (
	"math"
	"runtime"
	"sync"
	"time"
)

type SysStats struct {
	CPUPercent   float64    `json:"cpuPercent"`
	CPUCores     int        `json:"cpuCores"`
	CPUModel     string     `json:"cpuModel,omitempty"`
	MemUsed      uint64     `json:"memUsed"`
	MemTotal     uint64     `json:"memTotal"`
	MemPercent   float64    `json:"memPercent"`
	SwapUsed     uint64     `json:"swapUsed"`
	SwapTotal    uint64     `json:"swapTotal"`
	SwapPercent  float64    `json:"swapPercent"`
	DiskUsed     uint64     `json:"diskUsed"`
	DiskTotal    uint64     `json:"diskTotal"`
	DiskPercent  float64    `json:"diskPercent"`
	Load         [3]float64 `json:"load"`
	OSUptime     uint64     `json:"osUptime"`
	PanelUptime  string     `json:"panelUptime"`
	PanelMem     uint64     `json:"panelMem"`
	GoVersion    string     `json:"goVersion"`
	OSName       string     `json:"osName,omitempty"`
	Kernel       string     `json:"kernel,omitempty"`
	TCPCount     int        `json:"tcpCount"`
	UDPCount     int        `json:"udpCount"`
	NetUpSpeed   uint64     `json:"netUpSpeed"`
	NetDownSpeed uint64     `json:"netDownSpeed"`
	NetSentTotal uint64     `json:"netSentTotal"`
	NetRecvTotal uint64     `json:"netRecvTotal"`
}

var (
	sysMu       sync.RWMutex
	cachedSys   SysStats
	sysInitOnce sync.Once
)

func roundPct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	v := (float64(used) / float64(total)) * 100
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return math.Round(v*10) / 10
}

func clampPct(v float64) float64 {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > 100 {
		return 100
	}
	return math.Round(v*10) / 10
}

func startSysSampler() {
	sysInitOnce.Do(func() {
		sampleSysOnce(true)
		go func() {
			tk := time.NewTicker(2 * time.Second)
			defer tk.Stop()
			for range tk.C {
				sampleSysOnce(false)
			}
		}()
	})
}

func sampleSysOnce(initial bool) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	st := collectPlatformSysStats(initial)
	st.CPUCores = runtime.NumCPU()
	st.PanelMem = ms.Sys
	st.GoVersion = runtime.Version()
	st.PanelUptime = time.Since(started).Round(time.Second).String()

	sysMu.Lock()
	cachedSys = st
	sysMu.Unlock()
}

func currentSysStats() SysStats {
	startSysSampler()
	sysMu.RLock()
	st := cachedSys
	sysMu.RUnlock()
	st.PanelUptime = time.Since(started).Round(time.Second).String()
	return st
}
