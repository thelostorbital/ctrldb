// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostpeer

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestReadKernelPeerCredentials(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ctrldb-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "peer.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	peer, err := Read(conn)
	if err != nil || peer.PID != uint32(os.Getpid()) || peer.UID != uint32(os.Geteuid()) || peer.GID != uint32(os.Getegid()) {
		t.Fatal("wrong kernel peer credentials", peer, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(conn); err == nil {
		t.Fatal("closed descriptor accepted")
	}
	if _, err := Read(nil); err == nil {
		t.Fatal("nil connection accepted")
	}
}
