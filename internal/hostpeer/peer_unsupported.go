// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostpeer

import "net"

// Read refuses platforms without the supported Linux peer-credential semantics.
func Read(*net.UnixConn) (Credentials, error) { return Credentials{}, errPeer }
