// internal/server/sysinfo_other.go
//go:build !linux

package server

func readSystemMemory() (totalBytes, usedBytes uint64, usedPercent float64) {
	return 0, 0, 0
}

func readDiskUsage(_ string) (totalBytes, usedBytes, freeBytes uint64, usedPercent float64) {
	return 0, 0, 0, 0
}
