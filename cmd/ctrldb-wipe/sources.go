// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

// The durable control store adapter (M1-05) is not merged yet. Until it is
// wired by M1-09, the job consumes canonical local documents and writes
// create-only local records. The formats below are interim and strict.
const (
	lifetimeRecordsSchemaV1 = "ctrldb.ctrlboard.dev/test-wipe-lifetime-records/v1"
	historySchemaV1         = "ctrldb.ctrlboard.dev/test-wipe-history/v1"
	maxDocumentBytes        = 4 << 20
)

var errInvalidDocument = errors.New("invalid wipe input document")

type lifetimeRecordWire struct {
	ProjectID            string    `json:"projectId"`
	RunID                string    `json:"runId"`
	PlanID               string    `json:"planId"`
	PlanHash             string    `json:"planHash"`
	OperationID          string    `json:"operationId"`
	RecordID             string    `json:"recordId"`
	RecordGeneration     uint64    `json:"recordGeneration"`
	CreatedAt            time.Time `json:"createdAt"`
	ExpiresAt            time.Time `json:"expiresAt"`
	RevocationWorkflowID string    `json:"revocationWorkflowId"`
	Revision             string    `json:"revision"`
	ObservedAt           time.Time `json:"observedAt"`
	ValidUntil           time.Time `json:"validUntil"`
}

type lifetimeRecordsWire struct {
	SchemaVersion string               `json:"schemaVersion"`
	Records       []lifetimeRecordWire `json:"records"`
}

type historyWire struct {
	SchemaVersion string                        `json:"schemaVersion"`
	PriorRuns     uint64                        `json:"priorRuns"`
	Outstanding   []cleanup.OutstandingDeletion `json:"outstanding"`
}

func readDocument(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is unreadable", errInvalidDocument, filepath.Base(path))
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxDocumentBytes+1))
	if err != nil || len(data) > maxDocumentBytes {
		return nil, fmt.Errorf("%w: %s is unreadable or too large", errInvalidDocument, filepath.Base(path))
	}
	return data, nil
}

func decodeStrict(data []byte, target any) error {
	duplicateDecoder := json.NewDecoder(bytes.NewReader(data))
	duplicateDecoder.UseNumber()
	if err := inspectFoldedJSON(duplicateDecoder); err != nil {
		return errInvalidDocument
	}
	if token, err := duplicateDecoder.Token(); !errors.Is(err, io.EOF) || token != nil {
		return errInvalidDocument
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errInvalidDocument
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errInvalidDocument
	}
	return nil
}

func inspectFoldedJSON(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make([]string, 0)
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return keyErr
			}
			key, ok := keyToken.(string)
			if !ok {
				return errInvalidDocument
			}
			for _, prior := range seen {
				if strings.EqualFold(prior, key) {
					return errInvalidDocument
				}
			}
			seen = append(seen, key)
			if err := inspectFoldedJSON(decoder); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := inspectFoldedJSON(decoder); err != nil {
				return err
			}
		}
	default:
		return errInvalidDocument
	}
	closing, err := decoder.Token()
	if err != nil || closing != map[json.Delim]json.Delim{'{': '}', '[': ']'}[delimiter] {
		return errInvalidDocument
	}
	return nil
}

func loadHarnessState(path string) (isolation.HarnessStateV1, error) {
	data, err := readDocument(path)
	if err != nil {
		return isolation.HarnessStateV1{}, err
	}
	state, err := isolation.ParseHarnessStateV1(data)
	if err != nil {
		return isolation.HarnessStateV1{}, fmt.Errorf("%w: harness state", errInvalidDocument)
	}
	return state, nil
}

func loadLifetimeRecords(path string) ([]cleanup.LifetimeRecord, error) {
	data, err := readDocument(path)
	if err != nil {
		return nil, err
	}
	var wire lifetimeRecordsWire
	if err := decodeStrict(data, &wire); err != nil || wire.SchemaVersion != lifetimeRecordsSchemaV1 {
		return nil, fmt.Errorf("%w: lifetime records", errInvalidDocument)
	}
	records := make([]cleanup.LifetimeRecord, 0, len(wire.Records))
	for _, item := range wire.Records {
		if !documentUTC(item.CreatedAt) || !documentUTC(item.ExpiresAt) || !documentUTC(item.ObservedAt) || !documentUTC(item.ValidUntil) {
			return nil, fmt.Errorf("%w: lifetime record %s has a non-UTC timestamp", errInvalidDocument, item.RecordID)
		}
		contract := isolation.RunLifetimeContract{
			ProjectID: item.ProjectID, RunID: item.RunID, Plan: isolation.PlanIdentity{ID: item.PlanID, Hash: item.PlanHash},
			OperationID: item.OperationID, RecordID: item.RecordID, RecordGeneration: item.RecordGeneration,
			CreatedAt: item.CreatedAt.UTC(), ExpiresAt: item.ExpiresAt.UTC(), RevocationWorkflowID: item.RevocationWorkflowID,
		}
		fingerprint, err := isolation.RunLifetimeContractFingerprint(contract)
		if err != nil || fingerprint != item.Revision {
			return nil, fmt.Errorf("%w: lifetime record %s does not bind its revision", errInvalidDocument, item.RecordID)
		}
		records = append(records, cleanup.LifetimeRecord{Contract: contract, Expected: isolation.OwnershipRecordExpectation{
			RecordID: item.RecordID, RecordGeneration: item.RecordGeneration, Revision: item.Revision,
			ObservedAt: item.ObservedAt.UTC(), ValidUntil: item.ValidUntil.UTC(),
		}})
	}
	return records, nil
}

func documentUTC(value time.Time) bool {
	if value.IsZero() {
		return false
	}
	_, offset := value.Zone()
	return offset == 0
}

func loadHistory(path string) (cleanup.History, error) {
	data, err := readDocument(path)
	if err != nil {
		return cleanup.History{}, err
	}
	var wire historyWire
	if err := decodeStrict(data, &wire); err != nil || wire.SchemaVersion != historySchemaV1 {
		return cleanup.History{}, fmt.Errorf("%w: history", errInvalidDocument)
	}
	return cleanup.History{PriorRuns: wire.PriorRuns, Outstanding: append([]cleanup.OutstandingDeletion(nil), wire.Outstanding...)}, nil
}

// fileJournal writes create-only records beneath the record directory. An
// existing file is never overwritten, so a rerun cannot erase evidence.
type fileJournal struct {
	directory string
	planName  string
	sequence  int
}

func newFileJournal(directory string) (*fileJournal, error) {
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: record directory is not a directory", errInvalidDocument)
	}
	return &fileJournal{directory: directory}, nil
}

func (journal *fileJournal) RecordPlan(_ context.Context, record cleanup.WipeRecordV1) error {
	encoded, err := record.CanonicalJSON()
	if err != nil {
		return err
	}
	journal.planName = record.PlannedAt.UTC().Format("2006-01-02T150405Z") + "-run" + strconv.FormatUint(record.RunNumber, 10)
	return journal.create(journal.planName+".json", encoded)
}

func (journal *fileJournal) RecordDeletion(_ context.Context, record cleanup.DeletionRecordV1) error {
	if journal.planName == "" {
		return errors.New("deletion recorded before its plan")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	journal.sequence++
	name := fmt.Sprintf("%s-%03d-%d-%s.json", journal.planName, journal.sequence, record.Deletion.Sequence, record.Status)
	return journal.create(name, encoded)
}

func (journal *fileJournal) create(name string, data []byte) error {
	file, err := os.OpenFile(filepath.Join(journal.directory, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("record %s was not created: %w", name, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
