// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ServeEnrolledApplicationRotation owns conn and retains native custody until
// signed finish, refusal, expiry or disconnect. It exposes only read operations.
func ServeEnrolledApplicationRotation(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn) error {
	return serveEnrolledApplicationRotationMode(parent, root, releaseKey, version, pin, conn, false)
}

// ServeEnrolledApplicationRotationLifecycle selects the distinct V2 lifecycle
// stream. Every scheduling command still requires native exclusion, admitted
// evidence, durable intent and post-change verification. The caller must retain
// continuous ownership and journal its dispatch before sending a mutation.
func ServeEnrolledApplicationRotationLifecycle(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn) error {
	return serveEnrolledApplicationRotationMode(parent, root, releaseKey, version, pin, conn, true)
}

func serveEnrolledApplicationRotationMode(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn, lifecycle bool) error {
	if conn == nil {
		return ErrApplicationRotationRequest
	}
	defer func() { _ = conn.Close() }()
	if parent == nil || parent.Err() != nil || root == nil {
		return ErrApplicationRotationRequest
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if conn.SetDeadline(time.Now().Add(30*time.Second)) != nil {
		return ErrApplicationRotationRequest
	}
	signed, err := ReadMaintenanceMessage(conn, MaxApplicationRotationEnvelopeBytes)
	if err != nil || ctx.Err() != nil {
		return ErrApplicationRotationRequest
	}
	protocol, err := newApplicationRotationProtocolMode(root, releaseKey, version, pin, signed, walltime.Now(), lifecycle)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	return serveApplicationRotationProtocol(ctx, conn, protocol)
}

// protocol is owned by this loop and its one reader. The reader never calls
// dispatch or closes capabilities; cancellation lets the executing primitive
// finish its bounded operation before the loop closes its custody handles.
func serveApplicationRotationProtocol(parent context.Context, conn net.Conn, p *applicationRotationProtocol) error {
	defer p.close()
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}
	if parent == nil || parent.Err() != nil || conn == nil || p == nil {
		return ErrApplicationRotationRequest
	}
	ctx, cancel := context.WithDeadline(parent, p.request.request.Review.ValidUntil)
	p.ctx = ctx
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if conn.SetDeadline(p.request.request.ValidUntil) != nil {
		return ErrApplicationRotationRequest
	}
	var ready atomic.Bool
	ready.Store(true)
	messages := make(chan []byte, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			raw, err := ReadMaintenanceMessage(conn, MaxApplicationRotationCommandBytes)
			if err != nil || !ready.CompareAndSwap(true, false) {
				cancel()
				return
			}
			select {
			case messages <- raw:
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() { cancel(); _ = conn.Close(); <-readerDone }()
	challenge, err := json.Marshal(p.challenge)
	if err != nil || WriteMaintenanceMessage(conn, challenge, 4096) != nil {
		return ErrApplicationRotationRequest
	}
	for {
		var raw []byte
		select {
		case <-ctx.Done():
			return ErrApplicationRotationRequest
		case raw = <-messages:
		}
		result, err := p.dispatch(ctx, raw)
		if err != nil || ctx.Err() != nil {
			return ErrApplicationRotationRequest
		}
		if result.Kind == "finish" {
			// The signed command binds the preceding result digest.
			// There is deliberately no trailing response to lose on close.
			return nil
		}
		resultRaw, err := json.Marshal(result)
		if err != nil || len(resultRaw) > ApplicationRotationResultLimit(result.Kind) || conn.SetDeadline(p.request.request.ValidUntil) != nil {
			return ErrApplicationRotationRequest
		}
		ready.Store(true)
		if WriteMaintenanceMessage(conn, resultRaw, ApplicationRotationResultLimit(result.Kind)) != nil {
			return ErrApplicationRotationRequest
		}
	}
}
