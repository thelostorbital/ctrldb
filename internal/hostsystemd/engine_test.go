// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"testing"
)

type observedEnginePeer struct {
	pid    uint32
	closed bool
}

func (p *observedEnginePeer) PeerPID() uint32 { return p.pid }
func (p *observedEnginePeer) Close()          { p.closed = true }

func TestEngineConnectionBindsBothRunningInvocations(t *testing.T) {
	for _, fault := range []string{"", "before connect", "dockerd restart", "containerd restart", "wrong peer", "connect failure", "cancel", "same PID new invocation", "nil peer", "already canceled"} {
		t.Run(fault, func(t *testing.T) {
			loaded, bus, journal := startupFixture(t)
			running, err := loaded.StartUnits(context.Background(), journal)
			if err != nil {
				t.Fatal(err)
			}
			defer running.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			changePID := func(unit string) {
				bus.mu.Lock()
				bus.startup.running[unit]++
				bus.mu.Unlock()
			}
			if fault == "already canceled" {
				cancel()
			}
			if fault == "before connect" {
				changePID(loaded.files.UnitName())
			}
			peer := &observedEnginePeer{pid: running.Receipts()[1].MainPID}
			calls := 0
			err = running.connectEngine(ctx, func(_ context.Context, socket string, pid uint32) (enginePeer, error) {
				calls++
				if socket != loaded.files.Socket() || pid != peer.pid {
					t.Fatal("connection target is not bound to loaded engine")
				}
				switch fault {
				case "dockerd restart":
					changePID(loaded.files.UnitName())
				case "containerd restart":
					changePID(loaded.files.ContainerdUnitName())
				case "same PID new invocation":
					bus.mu.Lock()
					bus.startup.fault = "changed invocation"
					bus.mu.Unlock()
				case "nil peer":
					return nil, nil
				case "wrong peer":
					peer.pid++
				case "connect failure":
					return peer, errors.New("connection failed")
				case "cancel":
					cancel()
				}
				return peer, nil
			})
			if fault == "" {
				if err != nil || calls != 1 || peer.closed {
					t.Fatal("valid connection refused", err)
				}
				return
			}
			if err == nil {
				t.Fatal("invalid invocation connection accepted")
			}
			if fault == "before connect" || fault == "already canceled" {
				if calls != 0 {
					t.Fatal("drift permitted socket connection")
				}
			} else if calls != 1 || (!peer.closed && fault != "nil peer") {
				t.Fatal("failed connection was leaked or retried")
			}
		})
	}
}

func TestEngineConnectionRejectsMissingRunningProof(t *testing.T) {
	for _, running := range []*RunningUnits{nil, {}} {
		if client, err := running.OpenEngine(context.Background()); err == nil || client != nil {
			t.Fatal("missing running proof accepted")
		}
	}
}
