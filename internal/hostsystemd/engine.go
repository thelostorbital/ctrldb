// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

// OpenEngine authenticates the private socket against the original dockerd
// invocation, checking both services before and after connecting. The returned
// connection cannot reconnect. This observation does not establish filesystem
// or process isolation, release operation ownership, or authorize container work.
func (r *RunningUnits) OpenEngine(ctx context.Context) (*hostdocker.Client, error) {
	var client *hostdocker.Client
	err := r.connectEngine(ctx, func(ctx context.Context, socket string, pid uint32) (enginePeer, error) {
		var err error
		client, err = hostdocker.Open(ctx, socket, pid)
		return client, err
	})
	if err != nil {
		return nil, err
	}
	return client, nil
}

// The connector seam is private: production always uses kernel credentials.
type enginePeer interface {
	PeerPID() uint32
	Close()
}

func (r *RunningUnits) connectEngine(ctx context.Context, connect func(context.Context, string, uint32) (enginePeer, error)) error {
	if connect == nil || r.Revalidate(ctx) != nil {
		return errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	files := r.loaded.files
	// Receipt order is verified against the sealed unit list by Revalidate.
	pid := r.receipts[1].MainPID
	if r.receipts[1].Unit != files.UnitName() || pid <= 1 {
		return errManager
	}
	peer, err := connect(ctx, files.Socket(), pid)
	good := false
	defer func() {
		if !good && peer != nil {
			peer.Close()
		}
	}()
	if err != nil || peer == nil || peer.PeerPID() != pid || r.Revalidate(ctx) != nil || ctx.Err() != nil {
		return errManager
	}
	good = true
	return nil
}
