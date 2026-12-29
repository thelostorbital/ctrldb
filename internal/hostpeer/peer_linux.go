// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostpeer

import (
	"net"

	"golang.org/x/sys/unix"
)

// Read returns credentials captured by Linux at connection/listen time. They
// authenticate this connection's original peer, not a pathname or a later PID
// incarnation. The caller must separately verify the expected live process.
// See unix(7), SO_PEERCRED. No descriptor escapes the bounded Control callback.
func Read(conn *net.UnixConn) (Credentials, error) {
	if conn == nil {
		return Credentials{}, errPeer
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return Credentials{}, errPeer
	}
	var peer Credentials
	valid := false
	err = raw.Control(func(fd uintptr) {
		cred, readErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if readErr != nil || cred == nil || cred.Pid <= 1 {
			return
		}
		peer = Credentials{PID: uint32(cred.Pid), UID: cred.Uid, GID: cred.Gid}
		valid = true
	})
	if err != nil || !valid {
		return Credentials{}, errPeer
	}
	return peer, nil
}
