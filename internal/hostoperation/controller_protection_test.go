// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestControllerProtectionQueueIsBoundedAndRequiresReadiness(t *testing.T) {
	c := &ControllerChannel{commands: make(chan ControllerFrame, 1)}
	frame := ControllerFrame{Kind: "escrow", Document: []byte("synthetic")}
	if c.queueProtection(frame) {
		t.Fatal("command admitted before initialized readiness")
	}
	c.protectionReady = true
	if c.queueProtection(ControllerFrame{Kind: "delete"}) {
		t.Fatal("unknown operation admitted")
	}
	if !c.queueProtection(frame) || c.queueProtection(frame) {
		t.Fatal("queue not bounded to one pending operation")
	}
}
func TestControllerProtectionRefusesInvalidPermitsWithoutWrites(t *testing.T) {
	claim, _ := controllerClaimFixture(t)
	c := &ControllerChannel{ctx: context.Background(), claim: claim}
	state := &InitializedHost{claim: claim}
	before, err := os.ReadDir(claim.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"escrow", "storage", "access", "backup", "unknown"} {
		if _, err := dispatchProtection(c, state, claim.controller.key, host.EscrowConfiguration{}, host.PBMStorageConfiguration{}, host.AccessConfiguration{}, ControllerFrame{Kind: kind, Document: []byte("invalid")}); err == nil {
			t.Fatal("unverified permit dispatched", kind)
		}
	}
	if c.ServeProtection(state, config.ProvisioningConfiguration{}, false) == nil {
		t.Fatal("unbound manifest accepted")
	}
	after, err := os.ReadDir(claim.root.Name())
	if err != nil || len(before) != len(after) || state.escrowAttempted || state.accessAttempted {
		t.Fatal("refused protection changed host state", err)
	}
}
func TestControllerRefreshContinuesWithPendingProtectionCommand(t *testing.T) {
	claim, key := controllerClaimFixture(t)
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &ControllerChannel{ctx: ctx, cancel: cancel, conn: server, claim: claim, done: make(chan struct{}), protectionReady: true, commands: make(chan ControllerFrame, 1)}
	go c.receiveRefreshes()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	// Queue mechanics only: this unsigned command must still pass the separate
	// signed-permit dispatcher before it can ever cause a mutation.
	if _, err := client.Write(frameBytes(t, ControllerFrame{Kind: "escrow", Document: []byte("pending")})); err != nil {
		t.Fatal(err)
	}
	document, signature := signedControllerProof(t, key, controllerProof(claim, time.Now().UTC()))
	if _, err := client.Write(frameBytes(t, ControllerFrame{Kind: "ownership", Document: document, Signature: signature})); err != nil {
		t.Fatal(err)
	}
	ack, err := readControllerFrame(client)
	if err != nil || ack.Kind != "ownership-recorded" {
		t.Fatal("pending operation blocked ownership refresh", err)
	}
	if queued := <-c.commands; queued.Kind != "escrow" {
		t.Fatal("pending command lost")
	}
	c.Close()
}
