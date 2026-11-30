// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"time"
)

// journalTransportFake is a deployment object transport with one scripted
// original response. Each dispatch appends one byte to marker, so tests can
// prove single dispatch; mode selects the outcome the journal must preserve.
type journalTransportFake struct {
	raw      []byte
	mode     string
	marker   string
	response string
}

func (f *journalTransportFake) dispatch(ctx context.Context) ([]byte, error) {
	file, err := os.OpenFile(f.marker, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, _ = file.Write([]byte("x"))
	_ = file.Close()
	switch f.mode {
	case "partial", "diagnostic":
		return f.raw, errDeploymentLockInsert
	case "persistence":
		// The journal cannot persist the response it received.
		if err := os.Mkdir(f.response, 0o700); err != nil {
			return nil, err
		}
	case "cancel":
		<-ctx.Done()
		return f.raw, ctx.Err()
	}
	return f.raw, nil
}

func (f *journalTransportFake) insertDeploymentLock(ctx context.Context, _ sdkRuntime, _ sdkDeploymentLockInsertTarget) ([]byte, error) {
	return f.dispatch(ctx)
}

func (f *journalTransportFake) insertDeploymentPolicy(ctx context.Context, _ sdkRuntime, _ sdkDeploymentPolicyInsertTarget, _ time.Time) ([]byte, error) {
	return f.dispatch(ctx)
}

func (f *journalTransportFake) insertDeploymentAuditOwner(ctx context.Context, _ sdkRuntime, _ sdkDeploymentAuditOwnerInsertTarget, _ time.Time) ([]byte, error) {
	return f.dispatch(ctx)
}
