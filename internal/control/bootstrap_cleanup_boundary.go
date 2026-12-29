// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import "context"

// A clean bootstrap cannot release ownership or report completion after any
// compensating operation. Unknown listings preserve the same exclusion. This
// check grants no mutation capability and never adopts or deletes a record.
func requireNoBootstrapCleanup(ctx context.Context, store AuditEvidenceStore, envelope BootstrapEnvelopeV2) error {
	if ctx == nil || store == nil {
		return ErrInvalidStoreRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	prefix, err := BootstrapCleanupPrefix(envelope.Environment, envelope.OperationID)
	if err != nil {
		return err
	}
	records, err := store.List(ctx, prefix)
	if err != nil || len(records) != 0 {
		return invalidBootstrapRecord("clean reconstruction entered cleanup or listing unavailable")
	}
	return ctx.Err()
}
