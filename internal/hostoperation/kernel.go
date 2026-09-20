// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

var kernelReleasePattern = regexp.MustCompile(`^([1-9][0-9]{0,2})\.([0-9]{1,3})\.([0-9]{1,4})(?:-[A-Za-z0-9][A-Za-z0-9._+-]{0,96})?\n$`)
var errMongoKernel = errors.New("MongoDB host kernel is unknown or incompatible; verify the host image before acquiring a claim")

// CheckMongoKernel rejects the pinned MongoDB build's documented TCMalloc
// incompatibility with kernels 6.19 through 7.0.13. It is a read-only rejection
// gate, not certification of an otherwise untested operating-system image.
// https://www.mongodb.com/docs/v8.0/administration/production-notes/
func CheckMongoKernel(ctx context.Context) (string, error) {
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return "", errMongoKernel
	}
	file, err := os.Open("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", errMongoKernel
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil || ctx.Err() != nil {
		return "", errMongoKernel
	}
	return checkMongoKernelRelease(data)
}
func checkMongoKernelRelease(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 128 || strings.Contains(string(data), "-rc") {
		return "", errMongoKernel
	}
	match := kernelReleasePattern.FindSubmatch(data)
	if len(match) != 4 {
		return "", errMongoKernel
	}
	var version [3]int
	for i := range version {
		n, err := strconv.Atoi(string(match[i+1]))
		if err != nil || strconv.Itoa(n) != string(match[i+1]) {
			return "", errMongoKernel
		}
		version[i] = n
	}
	if version[0] < 4 || (version[0] == 6 && version[1] >= 19) || (version[0] == 7 && version[1] == 0 && version[2] < 14) {
		return "", errMongoKernel
	}
	return string(data[:len(data)-1]), nil
}
