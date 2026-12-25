// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type engineSocket struct {
	name     string
	pid      uint32
	identity os.FileInfo
}
type engineSockets struct {
	installed *InstalledEngine
	entry     engineEntry
	sockets   []engineSocket
}

// Called with the host claim locked. Socket paths are beneath the original
// root-only directory created by this installation. Peer credentials prove the
// root process; mode and inode checks reject links/replacements. No socket file
// is opened as a regular file, chmodded, adopted or removed.
func (s *InstalledEngine) observeSocketsLocked(ctx context.Context, receipts []hostsystemd.StartReceipt, readPeer func(*net.UnixConn) (hostpeer.Credentials, error)) (*engineSockets, error) {
	c := s.state.staged.inputs.claim
	if c.active != engineStartStep || s.state.verifyDirectoriesLocked(ctx, walltime.Now(), false) != nil || len(receipts) != 2 || readPeer == nil {
		return nil, errEngineInstall
	}
	files := s.state.staged.files
	if receipts[0].Unit != files.ContainerdUnitName() || receipts[1].Unit != files.UnitName() || receipts[0].MainPID <= 1 || receipts[1].MainPID <= 1 {
		return nil, errEngineInstall
	}
	result := &engineSockets{installed: s, sockets: []engineSocket{{name: "containerd.sock", pid: receipts[0].MainPID}, {name: "containerd.ttrpc", pid: receipts[0].MainPID}, {name: "engine.sock", pid: receipts[1].MainPID}}}
	for _, entry := range s.state.entries {
		if entry.directory && entry.item.name == filepath.Base(files.RuntimeDirectory()) && filepath.Base(entry.parent.name) == "run" {
			result.entry = entry
		}
	}
	if result.entry.parent == nil {
		return nil, errEngineInstall
	}
	if result.check(ctx, readPeer, true) != nil {
		return nil, errEngineInstall
	}
	return result, nil
}
func (s *engineSockets) check(ctx context.Context, readPeer func(*net.UnixConn) (hostpeer.Credentials, error), first bool) error {
	if s == nil || s.entry.parent == nil || readPeer == nil || ctx == nil || ctx.Err() != nil {
		return errEngineInstall
	}
	if !s.installed.state.validEngineStepLocked() || s.installed.state.verifyDirectoriesLocked(ctx, walltime.Now(), false) != nil {
		return errEngineInstall
	}
	for i := range s.sockets {
		socket := &s.sockets[i]
		relative := filepath.Join(s.entry.item.name, socket.name)
		before, err := s.entry.parent.root.Lstat(relative)
		if err != nil || !validEngineSocket(before) || (!first && (socket.identity == nil || !os.SameFile(before, socket.identity))) {
			return errEngineInstall
		}
		address := filepath.Join(s.entry.parent.name, relative)
		if probeEngineSocket(ctx, address, socket.pid, readPeer) != nil {
			return errEngineInstall
		}
		after, err := s.entry.parent.root.Lstat(relative)
		if err != nil || !validEngineSocket(after) || !os.SameFile(before, after) || before.Mode() != after.Mode() || s.installed.state.verifyDirectoriesLocked(ctx, walltime.Now(), false) != nil {
			return errEngineInstall
		}
		if first {
			socket.identity = after
		}
	}
	return nil
}
func validEngineSocket(info os.FileInfo) bool {
	return info != nil && info.Mode().Type() == os.ModeSocket && (info.Mode().Perm() == 0600 || info.Mode().Perm() == 0660)
}
func probeEngineSocket(ctx context.Context, address string, pid uint32, readPeer func(*net.UnixConn) (hostpeer.Credentials, error)) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", address)
	if err != nil {
		return errEngineInstall
	}
	defer func() { _ = conn.Close() }()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errEngineInstall
	}
	peer, err := readPeer(unixConn)
	if err != nil || ctx.Err() != nil || peer.PID != pid || peer.UID != 0 || peer.GID != 0 {
		return errEngineInstall
	}
	return nil
}
