// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
)

const LifetimeRecordSchemaV1 = "ctrldb.ctrlboard.dev/test-lifetime/v1"

var ErrInvalidLifetimeRecord = errors.New("invalid test lifetime record")

// LifetimeRecordDocumentV1 is the immutable, generation-independent payload
// stored at test/lifetime/<environment>/<runId>.json. The provider generation
// is deliberately not part of these bytes: it is server-assigned by the same
// create which persists them. A pinned read binds that generation before the
// complete RunLifetimeContract fingerprint is computed.
type LifetimeRecordDocumentV1 struct {
	Network              isolation.ResourceIdentity `json:"network,omitzero"`
	SchemaVersion        string                     `json:"schemaVersion"`
	ProjectID            string                     `json:"projectId"`
	RunID                string                     `json:"runId"`
	PlanID               string                     `json:"planId"`
	PlanHash             string                     `json:"planHash"`
	OperationID          string                     `json:"operationId"`
	RecordID             string                     `json:"recordId"`
	CreatedAt            time.Time                  `json:"createdAt"`
	ExpiresAt            time.Time                  `json:"expiresAt"`
	RevocationWorkflowID string                     `json:"revocationWorkflowId"`
}

// CanonicalJSON validates and returns the one accepted byte representation.
func (record LifetimeRecordDocumentV1) CanonicalJSON() ([]byte, error) {
	if record.SchemaVersion != LifetimeRecordSchemaV1 || record.ProjectID == "" || record.RunID == "" ||
		record.PlanID == "" || record.PlanHash == "" || record.OperationID == "" || record.RecordID == "" ||
		record.CreatedAt.IsZero() || record.ExpiresAt.IsZero() || record.RevocationWorkflowID == "" {
		return nil, ErrInvalidLifetimeRecord
	}
	if _, offset := record.CreatedAt.Zone(); offset != 0 {
		return nil, ErrInvalidLifetimeRecord
	}
	if _, offset := record.ExpiresAt.Zone(); offset != 0 {
		return nil, ErrInvalidLifetimeRecord
	}
	// Validate every semantic field through the existing authoritative
	// contract. Generation one is a validation placeholder only; Bind replaces
	// it with the server-observed value before producing evidence.
	if _, err := isolation.RunLifetimeContractFingerprint(record.contract(1)); err != nil {
		return nil, ErrInvalidLifetimeRecord
	}
	return json.Marshal(record)
}

// ParseLifetimeRecordDocumentV1 accepts only strict canonical bytes.
func ParseLifetimeRecordDocumentV1(input []byte) (LifetimeRecordDocumentV1, error) {
	var record LifetimeRecordDocumentV1
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return LifetimeRecordDocumentV1{}, ErrInvalidLifetimeRecord
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return LifetimeRecordDocumentV1{}, ErrInvalidLifetimeRecord
	}
	canonical, err := record.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, input) {
		return LifetimeRecordDocumentV1{}, ErrInvalidLifetimeRecord
	}
	return record, nil
}

// Bind combines immutable bytes with the exact generation and fresh pinned
// read window that were observed independently by the storage adapter.
func (record LifetimeRecordDocumentV1) Bind(generation uint64, observedAt, validUntil time.Time) (LifetimeRecord, error) {
	if generation == 0 || observedAt.IsZero() || validUntil.IsZero() || !observedAt.Before(validUntil) {
		return LifetimeRecord{}, ErrInvalidLifetimeRecord
	}
	for _, value := range []time.Time{observedAt, validUntil} {
		if _, offset := value.Zone(); offset != 0 {
			return LifetimeRecord{}, ErrInvalidLifetimeRecord
		}
	}
	contract := record.contract(generation)
	revision, err := isolation.RunLifetimeContractFingerprint(contract)
	if err != nil {
		return LifetimeRecord{}, ErrInvalidLifetimeRecord
	}
	return LifetimeRecord{
		Contract: contract,
		Expected: isolation.OwnershipRecordExpectation{
			RecordID: contract.RecordID, RecordGeneration: generation, Revision: revision,
			ObservedAt: observedAt, ValidUntil: validUntil,
		},
	}, nil
}

func (record LifetimeRecordDocumentV1) contract(generation uint64) isolation.RunLifetimeContract {
	return isolation.RunLifetimeContract{
		ProjectID: record.ProjectID, RunID: record.RunID, Network: record.Network,
		Plan:        isolation.PlanIdentity{ID: record.PlanID, Hash: record.PlanHash},
		OperationID: record.OperationID, RecordID: record.RecordID, RecordGeneration: generation,
		CreatedAt: record.CreatedAt, ExpiresAt: record.ExpiresAt, RevocationWorkflowID: record.RevocationWorkflowID,
	}
}
