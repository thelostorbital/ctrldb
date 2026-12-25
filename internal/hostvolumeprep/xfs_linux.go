// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostvolumeprep

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// The two XFS kernel calls pass fixed-size structures by address, which needs
// unsafe; this file is the only production file the architecture check allows
// to import it. Linux x86_64 ABI, fs/xfs/libxfs/xfs_fs.h (Linux v5.15):
// https://github.com/torvalds/linux/blob/v5.15/fs/xfs/libxfs/xfs_fs.h
// XFS_IOC_FSGEOMETRY = _IOR('X',126,256); XFS_IOC_FSGROWFSDATA = _IOW('X',110,16).
const (
	xfsGeometryRequest = 0x8100587E
	xfsGrowDataRequest = 0x4010586E
)

func xfsIoctl(fd int, request uintptr, buffer []byte) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(&buffer[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

// xfsGeometry reads the full 256-byte geometry of the filesystem behind fd.
var xfsGeometry = func(fd int) ([]byte, error) {
	raw := make([]byte, 256)
	return raw, xfsIoctl(fd, xfsGeometryRequest, raw)
}

// xfsGrowData grows the data section of the filesystem behind fd. The 16-byte
// argument is struct xfs_growfs_data {__u64 newblocks; __u32 imaxpct; pad}.
var xfsGrowData = func(fd int, argument []byte) error {
	if len(argument) != 16 {
		return errPrecondition
	}
	return xfsIoctl(fd, xfsGrowDataRequest, argument)
}
