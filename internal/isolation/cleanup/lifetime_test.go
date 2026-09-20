// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cleanup_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

func TestLifetimeRecordDocumentBindsServerGenerationAfterCanonicalRead(t *testing.T) {
	t.Parallel()
	document := validLifetimeDocument()
	encoded, err := document.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := cleanup.ParseLifetimeRecordDocumentV1(encoded)
	if err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(2026, 9, 11, 20, 0, 0, 0, time.UTC)
	record, err := parsed.Bind(17, observedAt, observedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if record.Contract.RecordGeneration != 17 || record.Expected.RecordGeneration != 17 || record.Expected.ObservedAt != observedAt {
		t.Fatalf("bound record = %#v", record)
	}
	want, err := isolation.RunLifetimeContractFingerprint(record.Contract)
	if err != nil || record.Expected.Revision != want {
		t.Fatalf("revision = %q, want %q, err=%v", record.Expected.Revision, want, err)
	}
	other, err := parsed.Bind(18, observedAt, observedAt.Add(time.Minute))
	if err != nil || other.Expected.Revision == record.Expected.Revision {
		t.Fatal("server generation did not change the complete lifetime fingerprint")
	}
}

func TestLifetimeRecordDocumentRejectsNoncanonicalOrInvalidInput(t *testing.T) {
	t.Parallel()
	encoded, err := validLifetimeDocument().CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][]byte{
		"unknown":    bytes.Replace(encoded, []byte(`"schemaVersion":`), []byte(`"extra":1,"schemaVersion":`), 1),
		"duplicate":  bytes.Replace(encoded, []byte(`"projectId":"example-project"`), []byte(`"projectId":"example-project","projectId":"other-project"`), 1),
		"whitespace": append(append([]byte(nil), encoded...), '\n'),
		"invalid":    bytes.Replace(encoded, []byte("example-project"), []byte("INVALID_PROJECT"), 1),
	} {
		if _, err := cleanup.ParseLifetimeRecordDocumentV1(input); !errors.Is(err, cleanup.ErrInvalidLifetimeRecord) {
			t.Errorf("%s error = %v", name, err)
		}
	}
	if _, err := validLifetimeDocument().Bind(0, time.Now().UTC(), time.Now().UTC().Add(time.Minute)); !errors.Is(err, cleanup.ErrInvalidLifetimeRecord) {
		t.Fatalf("zero generation error = %v", err)
	}
}

func validLifetimeDocument() cleanup.LifetimeRecordDocumentV1 {
	return cleanup.LifetimeRecordDocumentV1{
		SchemaVersion: cleanup.LifetimeRecordSchemaV1, ProjectID: "example-project", RunID: "run-0a1b",
		PlanID: "plan-0123456789abcdef", PlanHash: strings.Repeat("b", 64), OperationID: "op-0123456789abcdef",
		RecordID: "lifetime-0123456789abcdef", CreatedAt: time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 9, 11, 16, 0, 0, 0, time.UTC), RevocationWorkflowID: isolation.TestHarnessRevocationWorkflowID,
	}
}

func TestLifetimeRecordPreservesExactNetwork(t *testing.T) {
	t.Parallel()
	document := validLifetimeDocument()
	legacy, err := document.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacy, []byte(`"network"`)) {
		t.Fatal("legacy encoding changed")
	}
	document.Network = isolation.ResourceIdentity{
		Service: isolation.ComputeServiceName, Project: document.ProjectID,
		Scope: isolation.ResourceScopeGlobal, Location: "global", Kind: isolation.ComputeNetworkKind,
		Name: "ctrldb-test-01234567-vpc",
	}
	document.Network.CanonicalKey, err = isolation.CanonicalTargetKey(document.Network)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := document.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := cleanup.ParseLifetimeRecordDocumentV1(encoded)
	if err != nil {
		t.Fatal(err)
	}
	now := document.CreatedAt
	record, err := parsed.Bind(17, now, now.Add(time.Minute))
	if err != nil || record.Contract.Network != document.Network {
		t.Fatalf("network binding lost: %v", err)
	}
	parsed.Network = isolation.ResourceIdentity{}
	old, err := parsed.Bind(17, now, now.Add(time.Minute))
	if err != nil || old.Expected.Revision == record.Expected.Revision {
		t.Fatal("network omitted from revision")
	}
}
