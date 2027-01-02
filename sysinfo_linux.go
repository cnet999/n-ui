//go:build linux

package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	linuxStaticOnce sync.Once
	linuxCPUModel   string
	linuxOSName     string
	linuxKernel     string

	linuxSampleMu sync.Mutex
	prevCPUTotal  uint64
	prevCPUIdle   uint64
	prevNetRx     uint64
	prevNetTx     uint64
	prevNetAt     time.Time
)

func loadLinuxStaticMeta() {
	linuxStaticOnce.Do(func() {
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			linuxKernel = strings.TrimSpace(string(b))
		}
		if f, err := os.Open("/etc/os-release"); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					linuxOSName = strings.Trim(v, `"'`)
					break
				}
			}
			f.Close()
		}
		if f, err := os.Open("/proc/cpuinfo"); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := sc.Text()
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				key := strings.TrimSpace(k)
				val := strings.TrimSpace(v)
				if val == "" {
					continue
				}
				if key == "model name" || key == "Model" || key == "Hardware" || key == "Processor" {
					linuxCPUModel = val
					break
				}
			}
			f.Close()
		}
	})
}

func readProcCPU() (total, idle uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	return total, idle, total > 0
}

func readProcMem() (memUsed, memTotal, swapUsed, swapTotal uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
			vals[strings.TrimSpace(k)] = v * 1024
		}
	}
	memTotal = vals["MemTotal"]
	if avail, ok := vals["MemAvailable"]; ok && memTotal >= avail {
		memUsed = memTotal - avail
	} else {
		free := vals["MemFree"] + vals["Buffers"] + vals["Cached"]
		if memTotal >= free {
			memUsed = memTotal - free
		}
	}
	swapTotal = vals["SwapTotal"]
	swapFree := vals["SwapFree"]
	if swapTotal >= swapFree {
		swapUsed = swapTotal - swapFree
	}
	return
}

func readProcNetDev() (rx, tx uint64, ok bool) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		iface, rest, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		name := strings.TrimSpace(iface)
		if name == "" || name == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		r, e1 := strconv.ParseUint(fields[0], 10, 64)
		t, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 == nil && e2 == nil {
			rx += r
			tx += t
			ok = true
		}
	}
	return rx, tx, ok
}

func countProcSockets(files ...string) int {
	total := 0
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		lines := 0
		for sc.Scan() {
			lines++
		}
		f.Close()
		if lines > 1 {
			total += lines - 1
		}
	}
	return total
}

func collectPlatformSysStats(initial bool) SysStats {
	loadLinuxStaticMeta()
	var st SysStats
	st.CPUModel = linuxCPUModel
	st.OSName = linuxOSName
	st.Kernel = linuxKernel

	linuxSampleMu.Lock()
	if initial && prevCPUTotal == 0 {
		if t1, i1, ok := readProcCPU(); ok {
			prevCPUTotal, prevCPUIdle = t1, i1
			time.Sleep(80 * time.Millisecond)
		}
	}
	if t2, i2, ok := readProcCPU(); ok {
		if prevCPUTotal > 0 && t2 > prevCPUTotal {
			dt := t2 - prevCPUTotal
			var di uint64
			if i2 >= prevCPUIdle {
				di = i2 - prevCPUIdle
			}
			if dt >= di {
				st.CPUPercent = clampPct(float64(dt-di) / float64(dt) * 100)
			}
		}
		prevCPUTotal, prevCPUIdle = t2, i2
	}

	now := time.Now()
	if rx, tx, ok := readProcNetDev(); ok {
		st.NetRecvTotal = rx
		st.NetSentTotal = tx
		if !prevNetAt.IsZero() {
			el := now.Sub(prevNetAt).Seconds()
			if el > 0.1 {
				if rx >= prevNetRx {
					st.NetDownSpeed = uint64(float64(rx-prevNetRx) / el)
				}
				if tx >= prevNetTx {
					st.NetUpSpeed = uint64(float64(tx-prevNetTx) / el)
				}
			}
		}
		prevNetRx, prevNetTx, prevNetAt = rx, tx, now
	}
	linuxSampleMu.Unlock()

	st.MemUsed, st.MemTotal, st.SwapUsed, st.SwapTotal = readProcMem()
	st.MemPercent = roundPct(st.MemUsed, st.MemTotal)
	st.SwapPercent = roundPct(st.SwapUsed, st.SwapTotal)

	var fs syscall.Statfs_t
	if err := syscall.Statfs(".", &fs); err == nil && fs.Blocks > 0 {
		bsize := uint64(fs.Bsize)
		st.DiskTotal = fs.Blocks * bsize
		free := fs.Bavail * bsize
		if st.DiskTotal >= free {
			st.DiskUsed = st.DiskTotal - free
		}
		st.DiskPercent = roundPct(st.DiskUsed, st.DiskTotal)
	}

	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(fields); i++ {
			if v, err := strconv.ParseFloat(fields[i], 64); err == nil {
				st.Load[i] = v
			}
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil && v > 0 {
				st.OSUptime = uint64(v)
			}
		}
	}
	st.TCPCount = countProcSockets("/proc/net/tcp", "/proc/net/tcp6")
	st.UDPCount = countProcSockets("/proc/net/udp", "/proc/net/udp6")
	return st
}
