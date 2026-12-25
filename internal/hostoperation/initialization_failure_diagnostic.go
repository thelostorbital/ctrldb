// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"
)

// Carries only a fixed stage; provider, filesystem and database errors are never
// retained in this diagnostic. Failure grants no authority to retry or resume.
type initializationFailureDiagnostic struct{ stage string }

func (e initializationFailureDiagnostic) Error() string { return errInitialization.Error() }
func (e initializationFailureDiagnostic) Unwrap() error { return errInitialization }

// InitializationFailureStage returns a bounded diagnostic, never raw error text.
func InitializationFailureStage(err error) string {
	var failure initializationFailureDiagnostic
	if errors.As(err, &failure) && validInitializationFailureStage(failure.stage) {
		return failure.stage
	}
	return ""
}

func validInitializationFailureStage(stage string) bool {
	switch stage {
	case "admission", "layout", "volume", "recovery-material", "runtime-install", "job-inputs", "mongo-inputs", "pbm-inputs", "data-directory", "engine-stage", "systemd-open", "engine-namespace", "engine-install", "engine-load", "engine-start", "engine-observe", "image-prepare", "mongo-start", "mongo-ready", "job-prepare", "pbm-inputs-verify", "pbm-start", "pbm-heartbeat", "recovery-verify", "result-record", "replica-set-job", "root-user-job", "pbm-user-job", "mongo-revalidate", "job-next":
		return true
	default:
		return false
	}
}

// InitializationFailureReport is diagnostic evidence, never a success milestone.
type InitializationFailureReport struct {
	Schema      string `json:"schema"`
	ClaimSHA256 string `json:"claimSHA256"`
	Stage       string `json:"stage"`
}

// ParseInitializationFailureReport rejects noncanonical and unbound diagnostics.
func ParseInitializationFailureReport(frame ControllerFrame, claim string) (InitializationFailureReport, error) {
	var report InitializationFailureReport
	if frame.Kind != "initialization-failed" || len(frame.Signature) != 0 || len(frame.Document) > 1024 || !hashPattern.MatchString(claim) || json.Unmarshal(frame.Document, &report) != nil {
		return InitializationFailureReport{}, errControllerChannel
	}
	raw, err := json.Marshal(report)
	if err != nil || !bytes.Equal(raw, frame.Document) || report.Schema != "HostInitializationFailureV1" || report.ClaimSHA256 != claim || !validInitializationFailureStage(report.Stage) {
		return InitializationFailureReport{}, errControllerChannel
	}
	return report, nil
}

// ReportInitializationFailure makes one bounded best-effort report on the
// original stream. It cannot reconnect, revive authority or release the claim.
func (c *ControllerChannel) ReportInitializationFailure(err error) error {
	stage := InitializationFailureStage(err)
	if c == nil || c.ctx == nil || c.conn == nil || c.claim == nil || stage == "" {
		return errControllerChannel
	}
	return c.send("initialization-failed", InitializationFailureReport{"HostInitializationFailureV1", c.claim.Digest(), stage})
}

func (c *controllerContinuity) recordFailedInitialization(parent context.Context, a OwnershipExchangeAuthority, frame ControllerFrame) bool {
	if parent == nil || a == nil || c.container != "" || c.protectionReady {
		return false
	}
	if _, err := ParseInitializationFailureReport(frame, c.claim); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	frame.Document = bytes.Clone(frame.Document)
	_ = a.ObserveHostFrame(ctx, frame)
	return true
}
