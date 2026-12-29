// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ControllerActivationAuthority signs one normal-operation grant only after
// complete backup evidence and the independent PITR byte verification are
// durably recorded. BeforeActivation must revalidate and persist exact intent.
// A recorded activation is not quiescence proof or lock release.
type ControllerActivationAuthority interface {
	IssueActivation(context.Context, ActivationReady) (document, signature []byte, err error)
	BeforeActivation(context.Context, []byte, []byte) error
}

type activationResultEvent struct {
	Schema    string           `json:"schema"`
	Receipt   ActivationResult `json:"receipt"`
	Succeeded bool             `json:"succeeded"`
}

func validActivationReady(raw []byte, claim string) (ActivationReady, bool) {
	var ready ActivationReady
	if json.Unmarshal(raw, &ready) != nil {
		return ready, false
	}
	canonical, err := json.Marshal(ready)
	paths := bootFilePaths()
	if err != nil || !bytes.Equal(canonical, raw) || ready.Schema != "HostActivationReadyV1" || ready.ClaimSHA256 != claim || len(ready.Files) != len(paths) {
		return ready, false
	}
	for i, file := range ready.Files {
		if file.Path != paths[i] || !hashPattern.MatchString(file.SHA256) {
			return ready, false
		}
	}
	return ready, true
}

// reviewActivationEvent validates public activation frames before persistence.
func (c *controllerContinuity) reviewActivationEvent(frame ControllerFrame) error {
	switch frame.Kind {
	case "activation-ready":
		if c.protectionCompleted != len(protectionKinds) || !c.backupState.Complete() || !c.backupState.WindowObserved() || c.activationReady != nil || c.activationPending != nil {
			return errControllerChannel
		}
		if _, ok := validActivationReady(frame.Document, c.claim); !ok {
			return errControllerChannel
		}
	case "activation-result":
		var p activationResultEvent
		if c.activationPending == nil || json.Unmarshal(frame.Document, &p) != nil {
			return errControllerChannel
		}
		canonical, err := json.Marshal(p)
		if err != nil || !bytes.Equal(canonical, frame.Document) || p.Schema != "HostControllerActivationResultV1" {
			return errControllerChannel
		}
		if p.Succeeded && !VerifyActivationResult(p.Receipt, c.claim, c.activationPending, keyPin(c.key), walltime.Now()) {
			return errControllerChannel
		}
	default:
		return errControllerChannel
	}
	return nil
}

func (c *controllerContinuity) acceptActivationEvent(frame ControllerFrame) error {
	switch frame.Kind {
	case "activation-ready":
		ready, ok := validActivationReady(frame.Document, c.claim)
		if !ok {
			return errControllerChannel
		}
		c.activationReady = &ready
	case "activation-result":
		var p activationResultEvent
		if json.Unmarshal(frame.Document, &p) != nil || !p.Succeeded {
			return errControllerChannel
		}
		c.activated = true
	}
	return nil
}

// dispatchActivation sends the single grant after the PITR bytes were recorded.
// Any partial write is uncertain and is never repeated.
func (c *controllerContinuity) dispatchActivation(parent context.Context, authority OwnershipExchangeAuthority, until time.Time) error {
	a, ok := authority.(ControllerActivationAuthority)
	if !ok || c.activationReady == nil || !c.pitrRecorded || c.activationPending != nil || c.activated {
		return nil
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.stream.Close() })
	defer stop()
	document, signature, err := a.IssueActivation(ctx, *c.activationReady)
	if err != nil || ctx.Err() != nil || len(document) == 0 || len(document) > 16<<10 {
		return errControllerChannel
	}
	document, signature = bytes.Clone(document), bytes.Clone(signature)
	grant, err := VerifyBootAuthorization(c.key, document, signature, walltime.Now())
	if err != nil || !grant.InstallableAt(walltime.Now()) || grant.grant.ClaimSHA256 != c.claim || grant.grant.OperationID != c.admission.Request.OperationID {
		return errControllerChannel
	}
	for i, file := range grant.grant.Configuration.Files {
		if file != c.activationReady.Files[i] {
			return errControllerChannel
		}
	}
	if a.BeforeActivation(ctx, bytes.Clone(document), bytes.Clone(signature)) != nil || ctx.Err() != nil || !grant.InstallableAt(walltime.Now()) {
		return errControllerChannel
	}
	c.activationPending = document // Any partial write is uncertain; never resend.
	if writeSignedControllerFrame(c.stream, "activate", document, signature) != nil || ctx.Err() != nil {
		return errControllerChannel
	}
	if !stop() || ctx.Err() != nil {
		return errControllerChannel
	}
	return nil
}
