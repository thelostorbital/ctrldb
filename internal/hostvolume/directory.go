// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostvolume

import (
	"context"
	"os"
	"strconv"
)

// VerifyDirectory binds a caller-held directory to the exact observed mount.
// It neither exports a writable handle nor authorizes writes. The caller must
// keep the descriptor open throughout its operation and revalidate before use.
func (v *Volume) VerifyDirectory(ctx context.Context, directory *os.File) error {
	if v == nil || v.state == nil || directory == nil || ctx == nil || ctx.Err() != nil {
		return errVolume
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.directoryInfo == nil {
		return errVolume
	}
	observed, err := s.observe(ctx)
	if err != nil || observed != s.receipt {
		return errVolume
	}
	info, err := directory.Stat()
	if err != nil || !info.IsDir() || !os.SameFile(info, s.directoryInfo) {
		return errVolume
	}
	data, err := readBounded(s.root, "proc/self/fdinfo/"+strconv.FormatUint(uint64(directory.Fd()), 10), 4096)
	mountID, ok := descriptorMount(data)
	if err != nil || !ok || mountID != s.receipt.MountID {
		return errVolume
	}
	observed, err = s.observe(ctx)
	if err != nil || observed != s.receipt {
		return errVolume
	}
	return nil
}
