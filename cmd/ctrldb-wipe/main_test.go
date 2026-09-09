// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

func completeArgs(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	return []string{
		"--mode=test-wipe", "--project=example-project", "--account=ctrldb-test-wipe@example-project.iam.gserviceaccount.com",
		"--max-lifetime=6h", "--gcloud=/usr/bin/gcloud", "--search-path=/usr/bin:/bin", "--home=" + dir, "--cloudsdk-config=" + dir,
		"--state-file=" + filepath.Join(dir, "state.json"), "--lifetime-records-file=" + filepath.Join(dir, "records.json"),
		"--history-file=" + filepath.Join(dir, "history.json"), "--record-dir=" + dir,
	}
}

func TestParseOptionsRequiresEveryExplicitValue(t *testing.T) {
	t.Parallel()
	if _, err := parseOptions(completeArgs(t), &bytes.Buffer{}); err != nil {
		t.Fatalf("complete options error = %v", err)
	}
	for index := range completeArgs(t) {
		args := completeArgs(t)
		args = append(args[:index], args[index+1:]...)
		if _, err := parseOptions(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("dropping argument %d must fail", index)
		}
	}
	for name, args := range map[string][]string{
		"other mode":     append(completeArgs(t)[1:], "--mode=production-wipe"),
		"positional":     append(completeArgs(t), "ctrldb-test-run-0a1b-node"),
		"unknown flag":   append(completeArgs(t), "--execute-now"),
		"zero lifetime":  append(completeArgs(t), "--max-lifetime=0s"),
		"ambient config": {"--mode=test-wipe"},
	} {
		if _, err := parseOptions(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("%s must fail", name)
		}
	}
}

func TestRunRefusesBeforeAnyProcessWhenInputsAreInvalid(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--mode=test-wipe"}, &stdout, &stderr, time.Now); code != exitUsage {
		t.Fatalf("usage exit = %d", code)
	}
	args := completeArgs(t)
	args[4] = "--gcloud=" + filepath.Join(t.TempDir(), "missing", "gcloud")
	if code := run(args, &stdout, &stderr, time.Now); code != exitUsage {
		t.Fatalf("missing gcloud exit = %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("no result may be emitted before planning: %s", stdout.String())
	}
}

func TestLoadersRejectMalformedDocuments(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	if _, err := loadHarnessState(write("state.json", `{"schemaVersion":"ctrldb.ctrlboard.dev/harness-state/v1"}`)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("truncated state error = %v", err)
	}
	if _, err := loadHistory(write("history.json", `{"schemaVersion":"other","priorRuns":1,"outstanding":[]}`)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("wrong history schema error = %v", err)
	}
	if _, err := loadHistory(write("history2.json", `{"schemaVersion":"ctrldb.ctrlboard.dev/test-wipe-history/v1","priorRuns":1,"outstanding":[],"extra":1}`)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("unknown history field error = %v", err)
	}
	if _, err := loadHistory(write("history-folded-duplicate.json", `{"schemaVersion":"ctrldb.ctrlboard.dev/test-wipe-history/v1","SchemaVersion":"other","priorRuns":1,"outstanding":[]}`)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("case-folded duplicate history field error = %v", err)
	}
	if _, err := loadHistory(write("history-folded-duplicate.json", `{"schemaVersion":"ctrldb.ctrlboard.dev/test-wipe-history/v1","priorRuns":1,"PriorRuns":2,"outstanding":[]}`)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("case-folded duplicate history field error = %v", err)
	}
	history, err := loadHistory(write("history3.json", `{"schemaVersion":"ctrldb.ctrlboard.dev/test-wipe-history/v1","priorRuns":3,"outstanding":[{"CanonicalKey":"k","Attempts":2}]}`))
	if err != nil || history.PriorRuns != 3 || len(history.Outstanding) != 1 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	contract := isolation.RunLifetimeContract{
		ProjectID: "example-project", RunID: "run-0a1b", Plan: isolation.PlanIdentity{ID: "plan-0123456789abcdef", Hash: strings.Repeat("b", 64)},
		OperationID: "op-0123456789abcdef", RecordID: "lifetime-0123456789abcdef", RecordGeneration: 2,
		CreatedAt: time.Date(2026, 9, 9, 10, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 9, 9, 16, 0, 0, 0, time.UTC),
		RevocationWorkflowID: isolation.TestHarnessRevocationWorkflowID,
	}
	fingerprint, err := isolation.RunLifetimeContractFingerprint(contract)
	if err != nil {
		t.Fatalf("fingerprint error = %v", err)
	}
	record := func(revision string) string {
		return `{"schemaVersion":"ctrldb.ctrlboard.dev/test-wipe-lifetime-records/v1","records":[{"projectId":"example-project","runId":"run-0a1b","planId":"plan-0123456789abcdef","planHash":"` +
			strings.Repeat("b", 64) + `","operationId":"op-0123456789abcdef","recordId":"lifetime-0123456789abcdef","recordGeneration":2,"createdAt":"2026-09-09T10:00:00Z","expiresAt":"2026-09-09T16:00:00Z","revocationWorkflowId":"WF-TEST-01","revision":"` +
			revision + `","observedAt":"2026-09-09T19:59:00Z","validUntil":"2026-09-09T20:01:00Z"}]}`
	}
	records, err := loadLifetimeRecords(write("records.json", record(fingerprint)))
	if err != nil || len(records) != 1 || records[0].Expected.Revision != fingerprint {
		t.Fatalf("records = %+v, %v", records, err)
	}
	if _, err := loadLifetimeRecords(write("records2.json", record(strings.Repeat("0", 64)))); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("revision mismatch error = %v", err)
	}
	nonUTC := strings.Replace(record(fingerprint), `"createdAt":"2026-09-09T10:00:00Z"`, `"createdAt":"2026-09-09T11:00:00+01:00"`, 1)
	if _, err := loadLifetimeRecords(write("records-non-utc.json", nonUTC)); !errors.Is(err, errInvalidDocument) {
		t.Fatalf("non-UTC timestamp error = %v", err)
	}
}

func TestFileJournalIsCreateOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	journal, err := newFileJournal(dir)
	if err != nil {
		t.Fatalf("newFileJournal() error = %v", err)
	}
	if err := journal.RecordDeletion(context.Background(), cleanup.DeletionRecordV1{}); err == nil {
		t.Fatal("a deletion must not be recorded before its plan")
	}
	record := cleanup.WipeRecordV1{SchemaVersion: cleanup.WipeRecordSchemaV1, PlannedAt: time.Date(2026, 9, 9, 20, 0, 0, 0, time.UTC), RunNumber: 1}
	if err := journal.RecordPlan(context.Background(), record); err == nil {
		t.Fatal("an unsealed record must not be written")
	}
	name := filepath.Join(dir, "2026-09-09T200000Z-run1.json")
	if err := os.WriteFile(name, []byte("existing"), 0o600); err != nil {
		t.Fatalf("seed existing record: %v", err)
	}
	journal.planName = "2026-09-09T200000Z-run1"
	if err := journal.create("2026-09-09T200000Z-run1.json", []byte("new")); err == nil {
		t.Fatal("an existing record must not be overwritten")
	}
	data, err := os.ReadFile(name)
	if err != nil || string(data) != "existing" {
		t.Fatalf("existing record changed: %q, %v", data, err)
	}
	if _, err := newFileJournal(name); err == nil {
		t.Fatal("a file is not a record directory")
	}
}
