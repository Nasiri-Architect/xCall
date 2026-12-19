// internal/server/sysinfo_linux.go
//go:build linux

package server

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readSystemMemory() (totalBytes, usedBytes uint64, usedPercent float64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()

	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
	hasAvail := false

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
			hasAvail = true
		case "MemFree:":
			memFreeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		}
	}

	if memTotalKB == 0 {
		return 0, 0, 0
	}
	availKB := memAvailKB
	if !hasAvail {
		availKB = memFreeKB + buffersKB + cachedKB
	}
	if availKB > memTotalKB {
		availKB = memTotalKB
	}
	totalBytes = memTotalKB * 1024
	usedBytes = (memTotalKB - availKB) * 1024
	usedPercent = float64(usedBytes) / float64(totalBytes) * 100.0
	return totalBytes, usedBytes, usedPercent
}

func readDiskUsage(path string) (totalBytes, usedBytes, freeBytes uint64, usedPercent float64) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, 0, 0
	}
	blockSize := uint64(stat.Bsize)
	totalBytes = stat.Blocks * blockSize
	freeBytes = stat.Bavail * blockSize
	if totalBytes == 0 {
		return 0, 0, 0, 0
	}
	if freeBytes > totalBytes {
		freeBytes = totalBytes
	}
	usedBytes = totalBytes - freeBytes
	usedPercent = float64(usedBytes) / float64(totalBytes) * 100.0
	return totalBytes, usedBytes, freeBytes, usedPercent
}
