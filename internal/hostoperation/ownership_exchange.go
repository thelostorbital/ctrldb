// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"io"
	"sync"
	"time"
)

type ControllerOwnershipAcknowledgement struct {
	Schema      string `json:"schema"`
	ClaimSHA256 string `json:"claimSHA256"`
	Sequence    uint64 `json:"sequence"`
	ProofSHA256 string `json:"proofSHA256"`
}

// OwnershipExchangeAuthority must revalidate original approval, credentials,
// permissions and the SAME uninterrupted cloud owner before issuing each proof.
// BeforeOwnership durably records exact dispatch intent; RecordOwnership records
// the bound acknowledgement. ObserveHostFrame must validate/persist public
// milestones; accepting a milestone never releases ownership. All callbacks
// must honor their context and must not write to the owned protocol stream.
type OwnershipExchangeAuthority interface {
	IssueOwnership(context.Context, string, string, uint64) ([]byte, []byte, error)
	BeforeOwnership(context.Context, []byte, []byte) error
	RecordOwnership(context.Context, ControllerOwnershipAcknowledgement) error
	ObserveHostFrame(context.Context, ControllerFrame) error
}

type controllerContinuity struct {
	mu                  sync.Mutex
	used                bool
	stream              io.ReadWriteCloser
	key                 []byte
	admission           InitializationAdmission
	claim               string
	input               ValidatedRunnerInput
	container           string
	protectionReady     bool
	protectionPending   string
	protectionEscrow    *SignedEscrowStepProtection
	escrowChain         EscrowStepChain
	protectionStorage   *SignedPBMStorageStepProtection
	storageChain        PBMStorageStepChain
	protectionBackup    *SignedPBMBackupProtection
	storageReceipt      PBMStorageReceipt
	backupReceipt       hostmongo.BackupDispatchReceipt
	backupState         BackupObservationState
	protectionAccess    *SignedAccessProtection
	protectionCompleted int
	pitrRecorded        bool
	activationReady     *ActivationReady
	activationPending   []byte
	activated           bool
	protectionRestore   *SignedRestoreRehearsal
	restoreBase         *RestoreRehearsalReceipt
	// recoverCatalog is what a recovery's catalogue step found in the copy.
	recoverCatalog  *RestoreRehearsalReceipt
	restoreReceipts []RestoreRehearsalReceipt
	restoreComplete bool
}

// MaintainOwnership starts immediately after ExchangeAdmission. Only its live,
// successfully acknowledged handle can start this one-use loop; saved hashes
// cannot reconstruct it. Failure/cancellation closes the stream and never retries
// a proof, reconnects, clears claims or releases cloud ownership. This loop does
// not certify completion; terminal quiescence/release remain separate gates.
func (out AdmissionExchangeOutcome) MaintainOwnership(parent context.Context, authority OwnershipExchangeAuthority) error {
	return out.maintainOwnership(parent, authority, nil)
}

// MaintainOwnershipWithPITRBytes adds one independent object verification after
// the durable host window report. Ownership refreshes continue during downloads.
// Any exit cancels and joins the verifier. Even success never releases ownership
// or claims complete backup protection; final handoff remains a separate gate.
func (out AdmissionExchangeOutcome) MaintainOwnershipWithPITRBytes(parent context.Context, authority OwnershipExchangeAuthority, verifier PITRByteVerifier) error {
	recorder, _ := authority.(PITRByteRecorder)
	return out.maintainOwnership(parent, authority, &pitrVerificationWork{verifier: verifier, recorder: recorder})
}
func (out AdmissionExchangeOutcome) maintainOwnership(parent context.Context, authority OwnershipExchangeAuthority, work *pitrVerificationWork) (err error) {
	stage := "continuity-state"
	var session context.Context
	defer func() {
		if err != nil && OwnershipFailureStage(err) == "" {
			err = ownershipFailureDiagnostic{stage: stage}
		}
		// Runs after every other deferred cleanup, so the session context is
		// already done; its first recorded cause says who ended it.
		var failure ownershipFailureDiagnostic
		if session != nil && errors.As(err, &failure) && failure.end == "" {
			failure.end = ownershipCancellationStage(session, "session")
			err = failure
		}
	}()
	c := out.continuity
	if c == nil {
		return errControllerOwnership
	}
	c.mu.Lock()
	if c.used {
		c.mu.Unlock()
		return errControllerOwnership
	}
	c.used = true
	c.mu.Unlock()
	defer func() { _ = c.stream.Close() }()
	if parent == nil || parent.Err() != nil || authority == nil || work != nil && (work.verifier == nil || work.recorder == nil) {
		return errControllerOwnership
	}
	ctx, deadlineCancel := context.WithDeadline(parent, c.admission.Request.ExpiresAt)
	defer deadlineCancel()
	ctx, cancelCause := context.WithCancelCause(ctx)
	session = ctx
	// Every controller-side close (a refresh or proof deadline, a failed
	// step) first records that the controller ended the session, so the
	// reader's resulting read error cannot be mistaken for the host or
	// tunnel dropping the stream.
	c.stream = controllerClosedStream{c.stream, cancelCause}
	cancel := func() { cancelCause(context.Canceled) }
	defer func() { cancel(); work.join() }()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	frames := make(chan ControllerFrame, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for {
			frame, err := readControllerFrame(c.stream)
			if err != nil {
				cancelCause(errOwnershipStreamRead)
				return
			}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			default:
				cancelCause(errOwnershipFrameOverflow)
				return
			}
		}
	}()
	defer func() {
		cancel()
		_ = c.stream.Close()
		<-done
		// The reader queues a report before observing EOF. Preserve a valid
		// failed-command receipt even when EOF wins the cancellation race.
		// This path cannot accept success or dispatch another command.
		for {
			select {
			case frame := <-frames:
				if c.recordFailedInitialization(ctx, authority, frame) || c.recordFailedProtection(ctx, authority, frame) {
					return
				}
			default:
				return
			}
		}
	}()
	previous, until := c.admission.ObservedAt, c.admission.ValidUntil
	for sequence := uint64(1); sequence != 0; sequence++ {
		refreshStarted := time.Now()
		stage = "ownership-refresh"
		proof, err := c.refresh(ctx, authority, frames, sequence, previous, until)
		if errors.Is(err, errRestoreComplete) {
			return nil
		}
		if err != nil {
			return err
		}
		refreshDuration := time.Since(refreshStarted)
		previous, until = proof.ObservedAt, proof.ValidUntil
		if c.activated {
			// The host's activation result arrived while this refresh waited
			// for its acknowledgement (refresh observes every host frame).
			// Without this the session kept renewing until its deadline and
			// then failed (live-timings run ea6722d9: activation at 29:53,
			// session failed at its 45-minute end). Quiescence, cleanup and
			// lock release remain the caller's, as after a host-frame result.
			return nil
		}
		stage = "protection-or-activation-dispatch"
		if dispatchErr := c.dispatchNextProtection(ctx, authority, until); dispatchErr != nil {
			return ownershipFailureDiagnostic{stage: OwnershipFailureStage(dispatchErr)}
		}
		if c.dispatchActivation(ctx, authority, until) != nil {
			return errControllerOwnership
		}
		work.start(ctx, c.backupState)
		stage = "ownership-expiry"
		remaining := time.Until(until)
		if remaining <= 0 {
			return errControllerOwnership
		}
		// Provider reads, signing and acknowledgement consume the signed window.
		// Reserve twice the last exchange duration before sleeping; a shortened
		// window may require immediate renewal. This is scheduling only: refresh
		// remains bounded by the previous proof's unchanged expiry and performs
		// every original authority check, even when that bound cannot be met.
		delay := time.Duration(0)
		if refreshDuration < remaining/2 {
			delay = min(10*time.Second, remaining/2, remaining-2*refreshDuration)
		}
		timer := time.NewTimer(delay)
		waiting := true
		for waiting {
			select {
			case <-ctx.Done():
				stage = ownershipCancellationStage(ctx, "session")
				timer.Stop()
				if c.drainTerminal(ctx, authority, frames) {
					return nil
				}
				return errControllerOwnership
			case result := <-work.results():
				stage = "pitr-result-or-activation"
				if c.recordPITRBytes(ctx, work, result, until) != nil || c.dispatchActivation(ctx, authority, until) != nil {
					timer.Stop()
					return errControllerOwnership
				}
			case <-timer.C:
				waiting = false
			case frame := <-frames:
				stage = "host-frame"
				if c.observe(ctx, authority, frame, until) != nil {
					timer.Stop()
					return errControllerOwnership
				}
				if c.activated || c.restoreComplete {
					// The host durably installed and self-verified the signed
					// grant, or reported its final verified restore. Quiescence,
					// cleanup and lock release remain the caller's.
					timer.Stop()
					return nil
				}
				stage = "protection-or-activation-dispatch"
				if dispatchErr := c.dispatchNextProtection(ctx, authority, until); dispatchErr != nil {
					timer.Stop()
					return ownershipFailureDiagnostic{stage: OwnershipFailureStage(dispatchErr)}
				}
				if c.dispatchActivation(ctx, authority, until) != nil {
					timer.Stop()
					return errControllerOwnership
				}
				work.start(ctx, c.backupState)
			}
		}
	}
	return errControllerOwnership
}

func (c *controllerContinuity) refresh(parent context.Context, a OwnershipExchangeAuthority, frames <-chan ControllerFrame, sequence uint64, previous, until time.Time) (ControllerOwnershipProof, error) {
	stage := "refresh-state"
	fail := func() (ControllerOwnershipProof, error) {
		return ControllerOwnershipProof{}, ownershipFailureDiagnostic{stage: stage}
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	if ctx.Err() != nil || walltime.Now().Before(previous) {
		return fail()
	}
	stage = "refresh-issue"
	// The host may end its session while this issue's provider reads are in
	// flight. Cancelling them then makes the controller's lock manager treat
	// its ownership as lost, and the restore target's cleanup, which needs that
	// ownership, deletes nothing (live attempts 151 and 153). The issue
	// therefore ignores the session's cancellation and stops only at the
	// previous proof's expiry; the refresh still fails here once the session
	// has ended.
	issueCtx, stopIssue := context.WithDeadline(context.WithoutCancel(ctx), until)
	document, signature, err := a.IssueOwnership(issueCtx, c.claim, c.admission.OwnershipSHA256, sequence)
	stopIssue()
	if err != nil || ctx.Err() != nil || len(document) > 4096 || len(signature) != ed25519.SignatureSize {
		return fail()
	}
	document, signature = bytes.Clone(document), bytes.Clone(signature)
	stage = "refresh-proof"
	proof, err := c.verifyProof(document, signature, sequence, previous, walltime.Now())
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	stopProof := func() bool { return true }
	if proof.ValidUntil.Before(until) {
		bounded, release := context.WithDeadline(ctx, proof.ValidUntil)
		defer release()
		stopProof = context.AfterFunc(bounded, func() { _ = c.stream.Close() })
		defer stopProof()
		ctx = bounded
	}
	stage = "refresh-intent"
	if a.BeforeOwnership(ctx, bytes.Clone(document), bytes.Clone(signature)) != nil || ctx.Err() != nil {
		return fail()
	}
	stage = "refresh-dispatch-proof"
	if _, err := c.verifyProof(document, signature, sequence, previous, walltime.Now()); err != nil {
		return fail()
	}
	stage = "refresh-write"
	if writeSignedControllerFrame(c.stream, "ownership", document, signature) != nil {
		return fail()
	}
	sum := sha256.Sum256(document)
	expected := ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", c.claim, sequence, hex.EncodeToString(sum[:])}
	acknowledgement := func(frame ControllerFrame) (ControllerOwnershipAcknowledgement, bool) {
		var ack ControllerOwnershipAcknowledgement
		if len(frame.Signature) != 0 || json.Unmarshal(frame.Document, &ack) != nil {
			return ack, false
		}
		canonical, err := json.Marshal(ack)
		return ack, err == nil && bytes.Equal(canonical, frame.Document) && ack == expected
	}
	for {
		select {
		case <-ctx.Done():
			stage = ownershipCancellationStage(ctx, "refresh")
			// Close now, not only from the AfterFunc goroutine: when this
			// refresh's own deadline ended it, the session must record that
			// the controller closed the stream before the caller's deferred
			// cancel records a plain cancellation (GitHub race run, bed0277).
			// A parent or stream-read end has already recorded its cause.
			_ = c.stream.Close()
			// The reader enqueues every frame before it cancels on end of
			// stream, so an acknowledgement sent just before a disconnect is
			// already here. Preserve it as evidence; the refresh still fails
			// unless the drained frames complete a restore rehearsal.
			select {
			case frame := <-frames:
				if c.recordFailedInitialization(ctx, a, frame) || c.recordFailedProtection(ctx, a, frame) {
					return fail()
				}
				if ack, ok := acknowledgement(frame); ok && frame.Kind == "ownership-recorded" {
					record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					_ = a.RecordOwnership(record, ack)
					cancel()
				} else if frame.Kind != "ownership-recorded" && c.input.RestoreRehearsal() && c.observe(context.WithoutCancel(ctx), a, frame, time.Now().Add(10*time.Second)) == nil && (c.restoreComplete || c.drainTerminal(ctx, a, frames)) {
					return ControllerOwnershipProof{}, errRestoreComplete
				}
			default:
			}
			return fail()
		case frame := <-frames:
			stage = "refresh-host-frame"
			if frame.Kind != "ownership-recorded" {
				if c.observe(ctx, a, frame, until) != nil {
					return fail()
				}
				if c.restoreComplete {
					return ControllerOwnershipProof{}, errRestoreComplete
				}
				continue
			}
			stage = "refresh-acknowledgement"
			ack, ok := acknowledgement(frame)
			if !ok {
				return fail()
			}
			stage = "refresh-record"
			if recordAcknowledgement(ctx, a, ack, proof.ValidUntil) != nil || ctx.Err() != nil || !time.Now().Before(proof.ValidUntil) {
				return fail()
			}
			stage = "refresh-completion"
			if !stopProof() || !stop() || ctx.Err() != nil {
				return fail()
			}
			return proof, nil
		}
	}
}

// recordAcknowledgement durably records an acknowledgement the host already
// sent. A host that disconnects right after acknowledging ends the stream and
// cancels the session, but must not cut this record short: the acknowledged
// proof is evidence either way (the cancellation branch of refresh preserves
// it for the same reason). Operator cancellation, the session deadline and the
// proof's own expiry still stop the write; the refresh fails afterwards.
func recordAcknowledgement(ctx context.Context, a OwnershipExchangeAuthority, ack ControllerOwnershipAcknowledgement, expires time.Time) error {
	record, cancel := context.WithDeadline(context.WithoutCancel(ctx), expires)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		if !errors.Is(context.Cause(ctx), errOwnershipStreamRead) {
			cancel()
		}
	})
	defer stop()
	return a.RecordOwnership(record, ack)
}

func (c *controllerContinuity) observe(parent context.Context, a OwnershipExchangeAuthority, frame ControllerFrame, until time.Time) error {
	if len(frame.Signature) != 0 {
		return errControllerOwnership
	}
	if c.recordFailedInitialization(parent, a, frame) || c.recordFailedProtection(parent, a, frame) {
		return errControllerOwnership
	}
	activation := frame.Kind == "activation-ready" || frame.Kind == "activation-result"
	switch frame.Kind {
	case "initialized", "protection-ready", "protection-result", "backup-observation", "activation-ready", "activation-result":
	default:
		return errControllerOwnership
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	review, accept := c.reviewProtectionEvent, c.acceptProtectionEvent
	if activation {
		review, accept = c.reviewActivationEvent, c.acceptActivationEvent
	}
	if ctx.Err() != nil || review(frame) != nil {
		return errControllerOwnership
	}
	detached := frame
	detached.Document, detached.Signature = bytes.Clone(frame.Document), bytes.Clone(frame.Signature)
	if a.ObserveHostFrame(ctx, detached) != nil || ctx.Err() != nil {
		return errControllerOwnership
	}
	if accept(frame) != nil {
		return errControllerOwnership
	}
	if !stop() || ctx.Err() != nil {
		return errControllerOwnership
	}
	return nil
}

// A failed command is terminal regardless of whether its receipt can be saved.
// Use only the existing authenticated frame and already verified command; never
// accept arbitrary diagnostics, successful results, or a new authorization.
func (c *controllerContinuity) recordFailedProtection(parent context.Context, a OwnershipExchangeAuthority, frame ControllerFrame) bool {
	if parent == nil || a == nil || frame.Kind != "protection-result" || len(frame.Signature) != 0 || len(frame.Document) > 16<<10 {
		return false
	}
	var report protectionResultEvent
	if json.Unmarshal(frame.Document, &report) != nil || report.Succeeded || c.reviewProtectionEvent(frame) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	frame.Document = bytes.Clone(frame.Document)
	_ = a.ObserveHostFrame(ctx, frame)
	return true
}

func (c *controllerContinuity) verifyProof(document, signature []byte, sequence uint64, previous, now time.Time) (ControllerOwnershipProof, error) {
	var p ControllerOwnershipProof
	if len(document) == 0 || len(document) > 4096 || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(c.key), document, signature) || json.Unmarshal(document, &p) != nil {
		return p, errControllerOwnership
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || p.Schema != "HostControllerOwnershipV1" || p.ClaimSHA256 != c.claim || p.AdmissionOwnershipSHA256 != c.admission.OwnershipSHA256 || !hashPattern.MatchString(p.OwnershipSHA256) || p.Sequence != sequence || sequence == 0 || p.ObservedAt.Location() != time.UTC || p.ValidUntil.Location() != time.UTC || p.ObservedAt.Before(previous) || now.Before(p.ObservedAt) || !now.Before(p.ValidUntil) || !p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.After(p.ObservedAt.Add(MaxOwnershipProofValidity)) || p.ValidUntil.After(c.admission.Request.ExpiresAt) {
		return p, errControllerOwnership
	}
	return p, nil
}

// errRestoreComplete ends a restore rehearsal's exchange successfully: the
// target reported its final verified restore and closes the stream.
var errRestoreComplete = errors.New("restore rehearsal complete")

// drainTerminal observes frames the reader enqueued before end of stream. It
// can only complete a restore rehearsal; every other outcome stays a failure.
func (c *controllerContinuity) drainTerminal(parent context.Context, a OwnershipExchangeAuthority, frames <-chan ControllerFrame) bool {
	if !c.input.RestoreRehearsal() {
		return false
	}
	ctx := context.WithoutCancel(parent)
	for {
		select {
		case frame := <-frames:
			if frame.Kind == "ownership-recorded" || c.observe(ctx, a, frame, time.Now().Add(10*time.Second)) != nil {
				return false
			}
			if c.restoreComplete {
				return true
			}
		default:
			return c.restoreComplete
		}
	}
}

type controllerClosedStream struct {
	io.ReadWriteCloser
	end context.CancelCauseFunc
}

func (s controllerClosedStream) Close() error {
	s.end(errOwnershipControllerClose)
	return s.ReadWriteCloser.Close()
}
