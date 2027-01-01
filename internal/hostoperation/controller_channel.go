// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ControllerChannel owns one authenticated operation transport. Enrollment must
// independently supply the trusted session key; no frame may choose its key.
// Closing or losing the stream cancels native work but never clears its claim.
type ControllerChannel struct {
	activationProposed bool
	restoreMode        bool
	recoveryMode       bool
	ctx                context.Context
	cancel             context.CancelFunc
	conn               net.Conn
	claim              *Claim
	done               chan struct{}
	writeMu            sync.Mutex
	closeOnce          sync.Once
	operationMu        sync.Mutex
	protectionReady    bool
	protectionStarted  bool
	commands           chan ControllerFrame
	endMu              sync.Mutex
	end                string
}

// ended keeps the first fixed reason the session ended, for the runner's
// log. Attempt 112's host logged only that the session ended, so the
// controller's dropped stream and a failed host step looked the same.
func (c *ControllerChannel) ended(reason string) {
	c.endMu.Lock()
	defer c.endMu.Unlock()
	if c.end == "" {
		c.end = reason
	}
}

// EndReason reports the first recorded fixed reason, or the context's state
// when no path recorded one. It never contains peer or provider text.
func (c *ControllerChannel) EndReason() string {
	if c == nil {
		return "no-channel"
	}
	c.endMu.Lock()
	defer c.endMu.Unlock()
	switch {
	case c.end != "":
		return c.end
	case c.ctx != nil && errors.Is(c.ctx.Err(), context.DeadlineExceeded):
		return "request-expired"
	case c.ctx != nil && c.ctx.Err() != nil:
		return "channel-canceled"
	}
	return "unrecorded"
}

// OpenControllerChannel sends only the prepared public CA/request, requires
// fresh exact signed admission, acquires the native claim, then continuously
// receives ownership refreshes. No controller private key lives on the host.
// Caller must use channel.Context() for Initialize and subsequent host work.
func (p *PreparedInitialization) OpenControllerChannel(parent context.Context, conn net.Conn, root *os.Root, trustedSessionKey, releaseKey []byte) (*ControllerChannel, error) {
	if parent == nil || parent.Err() != nil || conn == nil || root == nil || len(trustedSessionKey) != ed25519.PublicKeySize {
		return nil, errControllerChannel
	}
	request, err := p.Request()
	if err != nil {
		return nil, errControllerChannel
	}
	ca, err := p.CertificatePEM()
	if err != nil {
		return nil, errControllerChannel
	}
	ctx, cancel := context.WithDeadline(parent, request.ExpiresAt)
	channel := &ControllerChannel{ctx: ctx, cancel: cancel, conn: conn, done: make(chan struct{})}
	// Interrupt even a peer that stalls halfway through a frame or never reads.
	go func() { <-ctx.Done(); _ = conn.Close() }()
	success := false
	defer func() {
		if !success {
			channel.loseAuthority()
			_ = conn.Close()
		}
	}()
	if channel.send("prepared", PreparedPublicInitialization{"HostPreparedInitializationV1", request, ca}) != nil {
		return nil, errControllerChannel
	}
	deadline := time.Now().Add(admissionHandshakeTimeout)
	if request.ExpiresAt.Before(deadline) {
		deadline = request.ExpiresAt
	}
	if conn.SetReadDeadline(deadline) != nil {
		return nil, errControllerChannel
	}
	frame, err := readControllerFrame(conn)
	if err != nil || frame.Kind != "admission" || ctx.Err() != nil {
		return nil, errControllerChannel
	}
	admission, err := VerifyAdmission(trustedSessionKey, frame.Document, frame.Signature, walltime.Now())
	if err != nil {
		return nil, errControllerChannel
	}
	claim, err := p.Acquire(ctx, root, admission, releaseKey, walltime.Now())
	if err != nil {
		return nil, errControllerChannel
	}
	channel.claim = claim
	if channel.send("claimed", ControllerClaimAcknowledgement{"HostControllerClaimV1", claim.Digest()}) != nil {
		return nil, errControllerChannel
	}
	success = true
	go channel.receiveRefreshes()
	return channel, nil
}
func (c *ControllerChannel) Context() context.Context { return c.ctx }
func (c *ControllerChannel) send(kind string, value any) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctx.Err() != nil || c.conn.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
		c.ended("send-after-end")
		c.cancel()
		return errControllerChannel
	}
	if err := writeControllerFrame(c.conn, kind, value); err != nil {
		c.ended("send-failed")
		c.cancel()
		return err
	}
	return nil
}
func (c *ControllerChannel) receiveRefreshes() {
	defer close(c.done)
	defer c.loseAuthority()
	for {
		c.claim.mu.Lock()
		until := c.claim.controller.until
		c.claim.mu.Unlock()
		// A closed peer can surface while arming the deadline or while
		// reading; the frame reader does not preserve a timeout's type, so a
		// lapsed window is recognised from the clock.
		readEnded := func() {
			switch {
			case c.ctx.Err() != nil:
				c.ended("read-after-end")
			case !time.Now().Before(until):
				c.ended("ownership-lapsed")
			default:
				c.ended("controller-stream-ended")
			}
		}
		if c.ctx.Err() != nil || c.conn.SetReadDeadline(until) != nil {
			readEnded()
			return
		}
		frame, err := readControllerFrame(c.conn)
		if err != nil {
			readEnded()
			return
		}
		if frame.Kind != "ownership" {
			if !c.queueProtection(frame) {
				c.ended("command-rejected")
				return
			}
			continue
		}
		if c.claim.RefreshControllerOwnership(c.ctx, frame.Document, frame.Signature, walltime.Now()) != nil {
			c.ended("ownership-refresh-rejected")
			return
		}
		var proof ControllerOwnershipProof
		if json.Unmarshal(frame.Document, &proof) != nil {
			c.ended("ownership-refresh-rejected")
			return
		}
		sum := sha256.Sum256(frame.Document)
		if c.send("ownership-recorded", ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", c.claim.Digest(), proof.Sequence, hex.EncodeToString(sum[:])}) != nil {
			return
		}
	}
}

// ReportInitialization reports a verified initialization milestone only. Backup
// protection, escrow, terminal completion and claim release remain separate.
func (c *ControllerChannel) ReportInitialization(state *InitializedHost) error {
	if c == nil || state == nil || state.claim != c.claim {
		return errControllerChannel
	}
	heartbeat, err := state.HeartbeatReceipt(c.ctx)
	if err != nil {
		return errControllerChannel
	}
	return c.send("initialized", struct {
		Schema                   string              `json:"schema"`
		Heartbeat                PBMHeartbeatReceipt `json:"heartbeat"`
		BackupProtectionVerified bool                `json:"backupProtectionVerified"`
		ClaimReleased            bool                `json:"claimReleased"`
	}{"HostControllerInitializationV1", heartbeat, false, false})
}
func (c *ControllerChannel) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() { c.cancel(); _ = c.conn.Close() })
	<-c.done
}

// Revoke after canceling in-flight work; a new caller context cannot resurrect
// a disconnected controller's still-unexpired last signature.
func (c *ControllerChannel) loseAuthority() {
	c.cancel()
	if c.claim != nil {
		c.claim.mu.Lock()
		if c.claim.controller != nil {
			c.claim.controller.lost = true
		}
		c.claim.mu.Unlock()
	}
}
