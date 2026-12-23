// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ServeRestoreRehearsal is the restore-target counterpart of ServeProtection:
// after initialization it accepts only the signed copied-storage
// configuration, one base restore and one point-in-time restore, in that
// order, and reports each receipt. It never escrows, grants access, backs up
// or activates; the target is deleted by the controller afterwards.
func (c *ControllerChannel) ServeRestoreRehearsal(state *InitializedHost, configuration config.ProvisioningConfiguration) error {
	if c == nil || c.claim == nil || state == nil || state.claim != c.claim || c.ctx == nil || c.ctx.Err() != nil || configuration.Revision() == "" || configuration.Revision() != c.claim.record.Request.ManifestSHA256 {
		return errControllerChannel
	}
	storage, err := host.RenderProvisionedPBMStorage(configuration)
	if err != nil {
		return errControllerChannel
	}
	c.claim.mu.Lock()
	var key []byte
	if c.claim.controller != nil {
		key = append([]byte(nil), c.claim.controller.key...)
	}
	c.claim.mu.Unlock()
	sum := sha256.Sum256(key)
	if len(key) != ed25519.PublicKeySize || c.claim.record.Request.PBMControllerKeySHA256 != hex.EncodeToString(sum[:]) {
		return errControllerChannel
	}
	c.operationMu.Lock()
	if c.protectionStarted {
		c.operationMu.Unlock()
		return errControllerChannel
	}
	c.protectionStarted, c.restoreMode = true, true
	c.operationMu.Unlock()
	defer c.loseAuthority()
	if c.ReportInitialization(state) != nil {
		return errControllerChannel
	}
	c.operationMu.Lock()
	c.commands = make(chan ControllerFrame, 1)
	c.protectionReady = true
	c.operationMu.Unlock()
	defer func() { c.operationMu.Lock(); c.protectionReady = false; c.operationMu.Unlock() }()
	if c.send("protection-ready", struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
	}{"HostControllerProtectionReadyV1", c.claim.Digest()}) != nil {
		return errControllerChannel
	}
	for completed := 0; completed < len(restoreKinds); {
		var frame ControllerFrame
		select {
		case <-c.ctx.Done():
			return errControllerChannel
		case frame = <-c.commands:
		}
		if frame.Kind != restoreKinds[completed] {
			return errControllerChannel
		}
		var receipt any
		if frame.Kind == "storage" {
			permit, verr := VerifyPBMStorageStepPermit(key, frame.Document, frame.Signature, walltime.Now())
			if verr != nil {
				err = verr
			} else {
				receipt, err = state.StorageStep(c.ctx, storage, permit)
			}
		} else {
			permit, verr := VerifyRestoreRehearsalPermit(key, frame.Document, frame.Signature, walltime.Now())
			if verr != nil || permit.permit.Kind != frame.Kind {
				err = errControllerChannel
			} else {
				receipt, err = state.RehearseRestore(c.ctx, storage, permit)
			}
		}
		report := struct {
			Schema    string `json:"schema"`
			Kind      string `json:"kind"`
			Receipt   any    `json:"receipt"`
			Succeeded bool   `json:"succeeded"`
			Terminal  bool   `json:"terminal"`
		}{"HostControllerProtectionResultV1", frame.Kind, receipt, err == nil, false}
		if err != nil {
			// The runner logs this fixed reason; attempt 151's target ended
			// with no reason the controller or its log could show.
			c.ended(frame.Kind + "-step-failed")
		}
		if c.send("protection-result", report) != nil || err != nil {
			return errControllerChannel
		}
		if frame.Kind != "storage" {
			completed++
		} else if step, ok := receipt.(PBMStorageStepReceipt); !ok || !step.Complete {
			return errControllerChannel
		} else if step.Step == "seal" {
			completed++
		}
	}
	// Keep the stream until the controller has processed the final result and
	// closes it, or the last ownership window lapses.
	<-c.ctx.Done()
	return nil
}
