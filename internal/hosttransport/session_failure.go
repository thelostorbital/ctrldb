// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"context"
	"errors"
	"net"
)

// SessionFailureEvidence contains only fixed local phase labels and error
// classifications. It is diagnostic evidence, never proof of remote effects.
type SessionFailureEvidence struct {
	Stage    string
	TimedOut bool
	Canceled bool
}

type sessionSetupFailure struct{ evidence SessionFailureEvidence }

func (e *sessionSetupFailure) Error() string { return errSession.Error() }
func (e *sessionSetupFailure) Unwrap() error { return errSession }

func setupFailure(ctx context.Context, stage string, cause error) error {
	var networkError net.Error
	timedOut := errors.Is(cause, context.DeadlineExceeded) || (errors.As(cause, &networkError) && networkError.Timeout())
	canceled := errors.Is(cause, context.Canceled)
	if ctx != nil {
		timedOut = timedOut || errors.Is(ctx.Err(), context.DeadlineExceeded)
		canceled = canceled || errors.Is(ctx.Err(), context.Canceled)
	}
	// Never retain the original error: SSH and remote errors may contain secrets.
	return &sessionSetupFailure{SessionFailureEvidence{stage, timedOut, canceled}}
}

// SessionFailure returns a detached, sanitized setup diagnostic, if available.
func SessionFailure(err error) *SessionFailureEvidence {
	var failure *sessionSetupFailure
	if !errors.As(err, &failure) {
		return nil
	}
	evidence := failure.evidence
	return &evidence
}
