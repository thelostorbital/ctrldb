// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostpeer"
)

var errConnection = errors.New("controller socket unavailable or identity changed")

func controllerConnection(ctx context.Context, root *os.Root, connect bool) (net.Conn, error) {
	if connect {
		return connectController(ctx, root, hostpeer.Read)
	}
	inherited := os.NewFile(3, "controller-channel")
	if inherited == nil {
		return nil, errConnection
	}
	conn, err := net.FileConn(inherited)
	_ = inherited.Close()
	if err != nil {
		return nil, errConnection
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errConnection
	}
	peer, err := hostpeer.Read(unix)
	if err != nil || peer.UID != 0 || peer.GID != 0 {
		_ = conn.Close()
		return nil, errConnection
	}
	return conn, nil
}

// The directory was authenticated by the runner before this call. No caller
// chooses the socket name; a failed connection never removes or replaces it.
// Root peer credentials supplement, never replace, signed session admission.
func connectController(parent context.Context, root *os.Root, peer func(*net.UnixConn) (hostpeer.Credentials, error)) (net.Conn, error) {
	if parent == nil || parent.Err() != nil || root == nil || peer == nil {
		return nil, errConnection
	}
	const name = "controller.sock"
	before, err := root.Lstat(name)
	if err != nil || before.Mode()&os.ModeSocket == 0 || before.Mode().Perm() != 0600 || before.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errConnection
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(root.Name(), name))
	if err != nil {
		return nil, errConnection
	}
	valid := false
	defer func() {
		if !valid {
			_ = conn.Close()
		}
	}()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errConnection
	}
	credentials, err := peer(unix)
	if err != nil || credentials.UID != 0 || credentials.GID != 0 {
		return nil, errConnection
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || ctx.Err() != nil {
		return nil, errConnection
	}
	valid = true
	return conn, nil
}
