// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

const maxBootstrapDocumentBytes = 8 << 20

// Bootstrap documents describe verified remote evidence at one boundary. A
// released lock is deliberately not presented as a completed operation: final
// provider quiescence and the durable operation record are separate gates.
type bootstrapInventory struct {
	Schema           string                   `json:"schema"`
	Project          string                   `json:"project"`
	Environment      string                   `json:"environment"`
	OperationID      string                   `json:"operationId"`
	EnvelopeSHA256   string                   `json:"envelopeSha256"`
	Boundary         string                   `json:"boundary"`
	CompletionProven bool                     `json:"completionProven"`
	Lock             BootstrapLockHandleV2    `json:"lock"`
	ReleaseResult    RecordRefV1              `json:"releaseResult"`
	Results          []BootstrapPhaseResultV1 `json:"results"`
}

// documentVerifiedBootstrap never uses a local journal as evidence. Publish
// separate immutable snapshots so release cannot silently overwrite the held
// boundary. Exact existing bytes may be read back after a local write failure;
// this does not authorize continuation or any provider mutation.
func documentVerifiedBootstrap(ctx context.Context, directory StateDirectory, audit AuditEvidenceStore,
	state ControlStore, envelope BootstrapEnvelopeV2, released bool,
) (BootstrapReconstruction, error) {
	reconstruction, err := reconstructBootstrapV2(ctx, audit, state, envelope, released)
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	boundary := "held"
	if released {
		boundary = "released"
	}
	inventory := bootstrapInventory{
		Schema: "ctrldb.ctrlboard.dev/bootstrap-inventory/v1", Project: envelope.Project,
		Environment: envelope.Environment, OperationID: envelope.OperationID,
		EnvelopeSHA256: envelope.EnvelopeSHA256, Boundary: boundary,
		Lock: reconstruction.FinalLock, ReleaseResult: reconstruction.ReleaseResult,
		Results: reconstruction.Results,
	}
	encoded, err := jsonCanonical(inventory)
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	base := "bootstrap-" + envelope.OperationID + "-" + boundary
	if err := publishBootstrapDocument(ctx, directory, base+"-inventory.json", encoded); err != nil {
		return BootstrapReconstruction{}, err
	}
	runbook := []byte(fmt.Sprintf(`# Bootstrap recovery evidence

This private snapshot records the %s lock boundary. It does not prove that the
operation completed or that provider work is quiescent.

Inventory: %s-inventory.json
Envelope SHA-256: %s

## Before investigation

Preserve the sealed envelope, approval, local state directory, and remote audit
objects. Use the explicit account, project, and locations from that envelope.
Do not delete the environment lock or rerun a failed creation or deletion.

## Evidence to inspect

Read the current lock generation and compare it with this inventory. Inspect
the remote owner, heartbeat, claims, results, cleanup records, and provider
operations. An unknown outcome requires an authoritative provider identity and
operation check; an API success alone does not establish the final state.

This inventory contains historical results, not a current provider inventory.
Re-read each exact provider identity and its dependencies before deciding on
recovery. Never infer ownership from a name, label, or absence in a baseline.

## Release and completion

A held lock must remain held while provider activity or an outcome is unknown.
A released lock without a verified final operation record is release-pending.
Neither state authorizes automated takeover or continuation in this release.
Obtain an evidence-checked recovery decision before any further mutation.
`, boundary, base, envelope.EnvelopeSHA256))
	if err := publishBootstrapDocument(ctx, directory, base+"-runbook.md", runbook); err != nil {
		return BootstrapReconstruction{}, err
	}
	return reconstruction, nil
}

func publishBootstrapDocument(ctx context.Context, directory StateDirectory, name string, content []byte) error {
	if ctx == nil || len(content) == 0 || len(content) > maxBootstrapDocumentBytes {
		return ErrInvalidStateFile
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	if !stateFileNamePattern.MatchString(name) {
		return ErrInvalidStateFile
	}
	target := filepath.Join(directory.Path(), name)
	if err := writePrivateFileExclusive(target, content); err != nil && !errors.Is(err, ErrStateFileConflict) {
		return err
	}
	if _, err := NewStateDirectory(directory.Path()); err != nil {
		return err
	}
	stored, err := readPrivateFile(target, maxBootstrapDocumentBytes)
	if err != nil || !bytes.Equal(stored, content) {
		return fmt.Errorf("%w: bootstrap document readback", ErrInvalidStateFile)
	}
	return ctx.Err()
}
