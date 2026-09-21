// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"
)

// AdmissionExchangeAuthority is supplied by the production controller. Issuing
// requires current approval, credentials, permissions and continuous ownership.
// BeforeDispatch must durably record the exact bytes and revalidate that same
// authority. These callbacks must honor cancellation. A signature is not proof
// that these external checks occurred; test implementations grant no authority.
type AdmissionExchangeAuthority interface {
	IssueAdmission(context.Context, []byte) (document, signature []byte, err error)
	BeforeDispatch(context.Context, []byte, []byte, []byte) error
	RecordClaim(context.Context, ControllerClaimAcknowledgement) error
}

type ControllerClaimAcknowledgement struct {
	Schema      string `json:"schema"`
	ClaimSHA256 string `json:"claimSHA256"`
}

type AdmissionExchangeOutcome struct {
	continuity *controllerContinuity
	// True means a native claim may exist, even when the acknowledgement is lost.
	DispatchAttempted bool
	// Acknowledgement is not independently verified claim custody or completion.
	Acknowledgement *ControllerClaimAcknowledgement
}

// ExchangeAdmission performs the controller half over an ALREADY authenticated
// original-host stream after independently verified release and enrollment.
// Failure closes the stream, never retries or releases ownership. Success leaves
// it open for immediate continuous ownership refreshes; caller owns its lifetime.
// This method does not open SSH, start a runner, issue authority or complete work.
func (v ValidatedRunnerInput) ExchangeAdmission(parent context.Context, stream io.ReadWriteCloser, key []byte, authority AdmissionExchangeAuthority) (out AdmissionExchangeOutcome, err error) {
	good := false
	if stream == nil {
		return out, errControllerChannel
	}
	defer func() {
		if !good {
			_ = stream.Close()
		}
	}()
	digest := sha256.Sum256(key)
	pin := hex.EncodeToString(digest[:])
	if parent == nil || parent.Err() != nil || authority == nil || len(v.data) == 0 || len(key) != ed25519.PublicKeySize || pin != v.input.Request.EscrowControllerKeySHA256 || pin != v.input.Request.PBMControllerKeySHA256 {
		return out, errControllerChannel
	}
	key = bytes.Clone(key)
	ctx, cancel := context.WithDeadline(parent, v.input.Request.ExpiresAt)
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, 30*time.Second)
	defer timeout()
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	frame, err := readControllerFrame(stream)
	if err != nil || frame.Kind != "prepared" || len(frame.Signature) != 0 || ctx.Err() != nil {
		return out, errControllerChannel
	}
	prepared, err := v.VerifyPreparedInitialization(frame.Document, time.Now().UTC())
	if err != nil {
		return out, errControllerChannel
	}
	document, signature, err := authority.IssueAdmission(ctx, bytes.Clone(frame.Document))
	if err != nil {
		return out, errControllerChannel
	}
	document, signature = bytes.Clone(document), bytes.Clone(signature)
	admission, err := VerifyAdmission(key, document, signature, time.Now().UTC())
	if err != nil || !admission.matches(prepared.Request, time.Now().UTC()) || ctx.Err() != nil {
		return out, errControllerChannel
	}
	if authority.BeforeDispatch(ctx, bytes.Clone(frame.Document), bytes.Clone(document), bytes.Clone(signature)) != nil {
		return out, errControllerChannel
	}
	if !admission.matches(prepared.Request, time.Now().UTC()) || ctx.Err() != nil {
		return out, errControllerChannel
	}
	// A partial write is ambiguous. Record that fact before the first byte.
	out.DispatchAttempted = true
	if writeSignedControllerFrame(stream, "admission", document, signature) != nil {
		return out, errControllerChannel
	}
	response, err := readControllerFrame(stream)
	if err != nil || response.Kind != "claimed" || len(response.Signature) != 0 {
		return out, errControllerChannel
	}
	var acknowledgement ControllerClaimAcknowledgement
	if json.Unmarshal(response.Document, &acknowledgement) != nil {
		return out, errControllerChannel
	}
	canonical, err := json.Marshal(acknowledgement)
	if err != nil || !bytes.Equal(canonical, response.Document) || acknowledgement.Schema != "HostControllerClaimV1" || !hashPattern.MatchString(acknowledgement.ClaimSHA256) {
		return out, errControllerChannel
	}
	out.Acknowledgement = &acknowledgement
	if authority.RecordClaim(ctx, acknowledgement) != nil || ctx.Err() != nil || !admission.matches(prepared.Request, time.Now().UTC()) {
		return out, errControllerChannel
	}
	// Detach only the handshake timeout; authenticated transport's parent context
	// must remain active and the caller must promptly provide ownership refreshes.
	if !stop() || ctx.Err() != nil {
		return out, errControllerChannel
	}
	out.continuity = &controllerContinuity{stream: stream, key: key, admission: admission.admission, claim: acknowledgement.ClaimSHA256, input: v}
	good = true
	return out, nil
}

func writeSignedControllerFrame(output io.Writer, kind string, document, signature []byte) error {
	raw, err := json.Marshal(ControllerFrame{kind, document, signature})
	if err != nil || len(raw) == 0 || len(raw) > maxControllerFrame {
		return errControllerChannel
	}
	framed := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(framed, uint32(len(raw)))
	copy(framed[4:], raw)
	n, err := output.Write(framed)
	if err != nil || n != len(framed) {
		return errControllerChannel
	}
	return nil
}
