// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
)

// Only these local sentinels become diagnostics. Never retain a peer's error,
// frame bytes, remote stderr, or an arbitrary parent cancellation cause.
var errOwnershipStreamRead = errors.New("ownership stream read ended")
var errOwnershipFrameOverflow = errors.New("ownership frame queue overflow")
var errOwnershipControllerClose = errors.New("ownership stream closed by the controller")

func ownershipCancellationStage(ctx context.Context, phase string) string {
	suffix := "canceled"
	switch context.Cause(ctx) {
	case errOwnershipStreamRead:
		suffix = "stream-read"
	case errOwnershipFrameOverflow:
		suffix = "frame-overflow"
	case errOwnershipControllerClose:
		suffix = "controller-closed"
	case context.DeadlineExceeded:
		suffix = "deadline"
	}
	return phase + "-" + suffix
}

// A local stage is retained without wrapping provider or peer error text.
// end records, for a failed session, which side ended it first: the stream
// read ending (host or tunnel), a frame overflow, the request deadline, or
// the controller's own cancellation. Attempt 112 failed mid-refresh with no
// way to tell these apart.
type ownershipFailureDiagnostic struct{ stage, end string }

func (e ownershipFailureDiagnostic) Error() string { return errControllerOwnership.Error() }
func (e ownershipFailureDiagnostic) Unwrap() error { return errControllerOwnership }

// OwnershipFailureStage reports only the local protocol stage that failed.
// It conveys no authority and never returns provider or peer diagnostics.
func OwnershipFailureStage(err error) string {
	var failure ownershipFailureDiagnostic
	if errors.As(err, &failure) {
		return failure.stage
	}
	var dispatch protectionDispatchFailure
	if errors.As(err, &dispatch) {
		return dispatch.stage
	}
	return ""
}

// OwnershipSessionEnd reports the fixed cause that ended a failed session, or
// "" when none was recorded. Like the stage, it never carries peer text.
func OwnershipSessionEnd(err error) string {
	var failure ownershipFailureDiagnostic
	if errors.As(err, &failure) {
		return failure.end
	}
	return ""
}

// Keep the channel error contract at the dispatch boundary. Only a fixed local
// stage crosses into the ownership diagnostic; authority error text is dropped.
type protectionDispatchFailure struct{ stage string }

func (e protectionDispatchFailure) Error() string { return errControllerChannel.Error() }
func (e protectionDispatchFailure) Unwrap() error { return errControllerChannel }
