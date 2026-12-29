// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

var errResourceUsage = errors.New("host resource usage unavailable")

// ResourceUsage is the host-observed share of space and memory in use. It is
// published instead of vendor agent metrics, which this stack does not install.
type ResourceUsage struct {
	RootPercent   float64 `json:"rootPercent"`
	DataPercent   float64 `json:"dataPercent"`
	MemoryPercent float64 `json:"memoryPercent"`
}

// filesystemUsedPercent matches df: blocks in use over blocks usable by an
// unprivileged writer, so reserved root blocks count as unavailable.
func filesystemUsedPercent(path string) (float64, error) {
	directory, err := os.Open(path)
	if err != nil {
		return 0, errResourceUsage
	}
	blocks, free, available, err := hostfs.Space(directory)
	if closeErr := directory.Close(); err != nil || closeErr != nil || blocks == 0 || free > blocks {
		return 0, errResourceUsage
	}
	used := blocks - free
	total := used + available
	if total == 0 {
		return 0, errResourceUsage
	}
	return 100 * float64(used) / float64(total), nil
}

// memoryUsedPercent derives used memory from MemTotal and MemAvailable.
func memoryUsedPercent(meminfo []byte) (float64, error) {
	values := map[string]uint64{}
	scanner := bufio.NewScanner(bytes.NewReader(meminfo))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[2] != "kB" || (fields[0] != "MemTotal:" && fields[0] != "MemAvailable:") {
			continue
		}
		if _, seen := values[fields[0]]; seen {
			return 0, errResourceUsage
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, errResourceUsage
		}
		values[fields[0]] = n
	}
	total, ok := values["MemTotal:"]
	available, availableOK := values["MemAvailable:"]
	if scanner.Err() != nil || !ok || !availableOK || total == 0 || available > total {
		return 0, errResourceUsage
	}
	return 100 * float64(total-available) / float64(total), nil
}

func observeResourceUsage(root, data string, readMeminfo func() ([]byte, error)) (ResourceUsage, error) {
	rootPercent, err := filesystemUsedPercent(root)
	if err != nil {
		return ResourceUsage{}, err
	}
	dataPercent, err := filesystemUsedPercent(data)
	if err != nil {
		return ResourceUsage{}, err
	}
	raw, err := readMeminfo()
	if err != nil {
		return ResourceUsage{}, errResourceUsage
	}
	memory, err := memoryUsedPercent(raw)
	if err != nil {
		return ResourceUsage{}, err
	}
	return ResourceUsage{rootPercent, dataPercent, memory}, nil
}

func readProcMeminfo() ([]byte, error) {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil, errResourceUsage
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, 64<<10))
}
