// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func frameBytes(t *testing.T, f ControllerFrame) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(out, uint32(len(raw)))
	copy(out[4:], raw)
	return out
}
func TestControllerFramesRejectAmbiguousAndOversizedInput(t *testing.T) {
	good := frameBytes(t, ControllerFrame{Kind: "admission", Document: []byte(`{}`), Signature: []byte("signature")})
	oversized := make([]byte, 4)
	binary.BigEndian.PutUint32(oversized, maxControllerFrame+1)
	duplicate := []byte(`{"kind":"admission","kind":"ownership","document":"e30=","signature":null}`)
	duplicateFrame := make([]byte, 4+len(duplicate))
	binary.BigEndian.PutUint32(duplicateFrame, uint32(len(duplicate)))
	copy(duplicateFrame[4:], duplicate)
	for _, raw := range [][]byte{nil, {0, 0, 0, 0}, oversized, good[:len(good)-1], duplicateFrame} {
		if _, err := readControllerFrame(bytes.NewReader(raw)); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if f, err := readControllerFrame(bytes.NewReader(good)); err != nil || f.Kind != "admission" {
		t.Fatal("canonical frame rejected", err)
	}
}
func TestControllerChannelCancellationUnblocksPartialAdmission(t *testing.T) {
	prepared, _ := preparationFixture(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		channel, err := prepared.OpenControllerChannel(ctx, server, root, make([]byte, ed25519.PublicKeySize), nil)
		if channel != nil {
			channel.Close()
		}
		result <- err
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	frame, err := readControllerFrame(client)
	if err != nil || frame.Kind != "prepared" {
		t.Fatal("missing public preparation", err)
	}
	if bytes.Contains(frame.Document, []byte("PRIVATE KEY")) {
		t.Fatal("private material exposed")
	}
	if _, err := client.Write([]byte{0, 0, 0, 100, '{'}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("partial admission accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation failed to unblock read")
	}
	if prepared.acquisitionAttempted {
		t.Fatal("partial frame reached native acquisition")
	}
	entries, err := os.ReadDir(root.Name())
	if err != nil || len(entries) != 0 {
		t.Fatal("partial admission wrote host state", err)
	}
}
func TestControllerChannelRecordsRefreshAndCancelsOnDisconnect(t *testing.T) {
	claim, key := controllerClaimFixture(t)
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channel := &ControllerChannel{ctx: ctx, cancel: cancel, conn: server, claim: claim, done: make(chan struct{})}
	go channel.receiveRefreshes()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	document, signature := signedControllerProof(t, key, controllerProof(claim, time.Now().UTC()))
	if _, err := client.Write(frameBytes(t, ControllerFrame{Kind: "ownership", Document: document, Signature: signature})); err != nil {
		t.Fatal(err)
	}
	ack, err := readControllerFrame(client)
	if err != nil || ack.Kind != "ownership-recorded" {
		t.Fatal("refresh not acknowledged", err)
	}
	_ = client.Close()
	select {
	case <-channel.done:
	case <-time.After(5 * time.Second):
		t.Fatal("disconnected reader stayed active")
	}
	if ctx.Err() == nil || !claim.controller.lost {
		t.Fatal("disconnect did not cancel work and revoke authority")
	}
	if channel.EndReason() != "controller-stream-ended" {
		t.Fatal("disconnect logged as", channel.EndReason())
	}
	if _, err := claim.root.Stat(claimName); err != nil {
		t.Fatal("disconnect removed durable claim", err)
	}
	channel.Close()
}
func TestControllerChannelExpiresWithoutRefresh(t *testing.T) {
	claim, _ := controllerClaimFixture(t)
	claim.controller.until = time.Now().Add(30 * time.Millisecond)
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channel := &ControllerChannel{ctx: ctx, cancel: cancel, conn: server, claim: claim, done: make(chan struct{})}
	go channel.receiveRefreshes()
	select {
	case <-channel.done:
	case <-time.After(5 * time.Second):
		t.Fatal("missing refresh did not expire stream")
	}
	if ctx.Err() == nil || !claim.controller.lost {
		t.Fatal("expired stream retained work context or authority")
	}
	if channel.EndReason() != "ownership-lapsed" {
		t.Fatal("lapsed ownership logged as", channel.EndReason())
	}
	if _, err := claim.root.Stat(claimName); err != nil {
		t.Fatal("expiry removed claim", err)
	}
}

// The runner log names a failed step only from the fixed command kinds.
func TestControllerChannelEndReasonUsesFixedNames(t *testing.T) {
	for kind, want := range map[string]string{"access": "access-step-failed", "storage": "storage-step-failed", "token=SYNTHETIC": "unknown-step-failed"} {
		if got := protectionEndReason(kind); got != want {
			t.Fatal(kind, got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	channel := &ControllerChannel{ctx: ctx, cancel: cancel}
	if channel.EndReason() != "unrecorded" {
		t.Fatal("live channel reported an end")
	}
	cancel()
	if channel.EndReason() != "channel-canceled" {
		t.Fatal("canceled channel", channel.EndReason())
	}
	channel.ended("access-step-failed")
	channel.ended("send-failed")
	if channel.EndReason() != "access-step-failed" {
		t.Fatal("first reason not kept", channel.EndReason())
	}
}

// A host observation is judged fresh at its arrival, not after it waited in
// the queue behind a slow ownership renewal (live attempt 174 refused a backup
// observation that arrived on time but was processed 30 s later).
func TestControllerFrameObservationTimeIsArrival(t *testing.T) {
	before := time.Now().UTC()
	frame, err := readControllerFrame(bytes.NewReader(frameBytes(t, ControllerFrame{Kind: "admission", Document: []byte(`{}`)})))
	after := time.Now().UTC()
	if err != nil || frame.received.Before(before) || frame.received.After(after) || frame.received.Location() != time.UTC {
		t.Fatal("frame arrival not stamped", err)
	}
	if raw, err := json.Marshal(frame); err != nil || strings.Contains(string(raw), "received") {
		t.Fatal("arrival time encoded", string(raw))
	}
	later := after.Add(40 * time.Second)
	if got := frame.ObservationTime(later); !got.Equal(frame.received) {
		t.Fatal("queued frame judged at processing time", got)
	}
	if got := frame.ObservationTime(before.Add(-time.Second)); !got.Equal(before.Add(-time.Second)) {
		t.Fatal("arrival after now used", got)
	}
	if got := (ControllerFrame{}).ObservationTime(later); !got.Equal(later) {
		t.Fatal("unstamped frame not judged at now", got)
	}

	desired, claim, receipt, now := backupReportFixture(t)
	raw, _ := json.Marshal(backupProgressReport(claim, receipt, 1, "done", now))
	queued := ControllerFrame{Kind: "backup-observation", Document: raw, received: now.Add(time.Second)}
	processed := now.Add(40 * time.Second)
	if _, err := (BackupObservationState{}).Next(raw, claim, receipt, desired, "rs0", now.Add(time.Hour), processed); err == nil {
		t.Fatal("fixture: a 40 s old observation should be stale at processing time")
	}
	if _, err := (BackupObservationState{}).Next(raw, claim, receipt, desired, "rs0", now.Add(time.Hour), queued.ObservationTime(processed)); err != nil {
		t.Fatal("observation fresh on arrival refused after queueing", err)
	}
	late := ControllerFrame{Kind: "backup-observation", Document: raw, received: now.Add(31 * time.Second)}
	if _, err := (BackupObservationState{}).Next(raw, claim, receipt, desired, "rs0", now.Add(time.Hour), late.ObservationTime(processed)); err == nil {
		t.Fatal("observation already stale on arrival accepted")
	}
}
