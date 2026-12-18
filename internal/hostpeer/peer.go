// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostpeer reads the kernel credentials of an already connected Unix
// stream socket. It cannot dial, mutate a socket, or authorize an operation.
package hostpeer

import "errors"

type Credentials struct {
	PID uint32
	UID uint32
	GID uint32
}

var errPeer = errors.New("unix peer credentials unavailable")
