// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Maintenance messages are length-prefixed canonical JSON documents. The
// signature envelope itself supplies the schema and preserves signed bytes;
// this framing layer neither authenticates nor grants maintenance authority.
// The caller selects the smaller phase-specific limit before allocation.
func ReadMaintenanceMessage(input io.Reader, maximum int) ([]byte, error) {
	if input == nil || maximum < 1 || maximum > MaxMaintenanceCommandBytes {
		return nil, ErrMaintenanceRequest
	}
	var header [4]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return nil, ErrMaintenanceRequest
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || uint64(size) > uint64(maximum) {
		return nil, ErrMaintenanceRequest
	}
	raw := make([]byte, int(size))
	if _, err := io.ReadFull(input, raw); err != nil {
		return nil, ErrMaintenanceRequest
	}
	return raw, nil
}

func WriteMaintenanceMessage(output io.Writer, raw []byte, maximum int) error {
	if output == nil || maximum < 1 || maximum > MaxMaintenanceCommandBytes || len(raw) == 0 || len(raw) > maximum {
		return ErrMaintenanceRequest
	}
	framed := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(raw)))
	copy(framed[4:], raw)
	if n, err := output.Write(framed); err != nil || n != len(framed) {
		return ErrMaintenanceRequest
	}
	return nil
}

// ServeEnrolledMaintenance owns conn, including on failure. The caller supplies
// the original root, release trust and independently enrolled key pin through
// authenticated SSH. Only a signed begin command may create the host fence.
// Disconnect, malformed input, pipelining or expiry cancel the active stage;
// the function waits for that stage's bounded outcome recording before return.
// A successful return acknowledges this host sequence only, never VM operation
// completion or permission to release the cloud owner or maintenance fence.
func ServeEnrolledMaintenance(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn) error {
	return serveEnrolledMaintenance(parent, root, releaseKey, version, pin, conn, false)
}

// ServeEnrolledMaintenanceResume drives a distinct signed post-restart stream.
// Admission alone has no effects; resume-begin must retain new-boot native
// authority and verify the original stop seal before creating recovery intent.
func ServeEnrolledMaintenanceResume(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn) error {
	return serveEnrolledMaintenance(parent, root, releaseKey, version, pin, conn, true)
}

func serveEnrolledMaintenance(parent context.Context, root *os.Root, releaseKey []byte, version, pin string, conn net.Conn, resume bool) error {
	if conn == nil {
		return ErrMaintenanceRequest
	}
	defer func() { _ = conn.Close() }()
	if parent == nil || parent.Err() != nil || root == nil {
		return ErrMaintenanceRequest
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if conn.SetDeadline(time.Now().Add(30*time.Second)) != nil {
		return ErrMaintenanceRequest
	}
	signed, err := ReadMaintenanceMessage(conn, MaxMaintenanceEnvelopeBytes)
	if err != nil || ctx.Err() != nil {
		return ErrMaintenanceRequest
	}
	create := newMaintenanceProtocol
	if resume {
		create = newMaintenanceResumeProtocol
	}
	protocol, err := create(root, releaseKey, version, pin, signed, walltime.Now())
	if err != nil {
		return ErrMaintenanceRequest
	}
	return serveMaintenanceProtocol(ctx, conn, protocol)
}

// protocol is owned by this loop and its one reader. The reader never calls
// dispatch or closes capabilities; cancellation lets the executing primitive
// record an acknowledged outcome before the loop closes its custody handles.
func serveMaintenanceProtocol(parent context.Context, conn net.Conn, p *maintenanceProtocol) error {
	defer p.close()
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}
	if parent == nil || parent.Err() != nil || conn == nil || p == nil {
		return ErrMaintenanceRequest
	}
	ctx, cancel := context.WithDeadline(parent, p.request.review.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if conn.SetDeadline(p.request.request.ValidUntil) != nil {
		return ErrMaintenanceRequest
	}
	var ready atomic.Bool
	ready.Store(true)
	messages := make(chan []byte, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			raw, err := ReadMaintenanceMessage(conn, MaxMaintenanceCommandBytes)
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
		return ErrMaintenanceRequest
	}
	for {
		var raw []byte
		select {
		case <-ctx.Done():
			return ErrMaintenanceRequest
		case raw = <-messages:
		}
		result, err := p.dispatch(ctx, raw)
		if err != nil || ctx.Err() != nil {
			return ErrMaintenanceRequest
		}
		if result.Kind == "finish" {
			// The signed command binds the preceding terminal result digest.
			// There is deliberately no trailing response to lose on close.
			return nil
		}
		resultRaw, err := json.Marshal(result)
		if err != nil || len(resultRaw) > 32768 || conn.SetDeadline(p.request.request.ValidUntil) != nil {
			return ErrMaintenanceRequest
		}
		ready.Store(true)
		if WriteMaintenanceMessage(conn, resultRaw, 32768) != nil {
			return ErrMaintenanceRequest
		}
	}
}
