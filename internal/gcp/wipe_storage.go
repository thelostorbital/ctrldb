// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	wipeHarnessStateName = "test/harness-state.json"
	wipeRecordsPrefix    = "test/wipe/"
	maxWipeStoreObjects  = 10000
)

var (
	wipePlanNamePattern = regexp.MustCompile(`^test/wipe/plans/([0-9]{20})-([0-9a-f]{64})\.json$`)
	wipeDeletionPattern = regexp.MustCompile(`^test/wipe/deletions/([0-9a-f]{64})/([0-9]{10})-([0-9]{10})-(issued|deleted|failed)\.json$`)
)

// WipeRuntimeStoreTarget is the complete storage identity sealed into the T7
// job. The returned store exposes only the three read prefixes and create-only
// wipe records required by the runtime.
type WipeRuntimeStoreTarget struct {
	Account       string
	Project       string
	ControlBucket string
	Environment   string
}

// WipeRuntimeStore is a capability-limited GCS adapter. It has no overwrite,
// compare-and-swap, delete, audit-bucket, or caller-selected prefix method.
type WipeRuntimeStore struct {
	google        *googleIdentityReader
	timeout       time.Duration
	projectNumber string
	clock         func() time.Time
	account       string
	project       string
	bucket        string
	environment   string
}

func NewWipeRuntimeStore(client *StorageClient, target WipeRuntimeStoreTarget) (*WipeRuntimeStore, error) {
	if client == nil || client.googleIdentity == nil || !accountPattern.MatchString(target.Account) ||
		!runProjectPattern.MatchString(target.Project) || !storageBucketNamePattern.MatchString(target.ControlBucket) {
		return nil, storageError(StorageFailureInvalid, "wipe store target")
	}
	if _, err := control.LockObjectName(target.Environment); err != nil {
		return nil, storageError(StorageFailureInvalid, "wipe store environment")
	}
	return &WipeRuntimeStore{
		google: client.googleIdentity, timeout: client.commandTimeout, clock: client.clock,
		account: target.Account, project: target.Project, bucket: target.ControlBucket, environment: target.Environment,
	}, nil
}

// LoadHarnessState reads the exact current state at a pinned generation.
func (store *WipeRuntimeStore) LoadHarnessState(ctx context.Context) (isolation.HarnessStateV1, error) {
	content, _, err := store.read(ctx, wipeHarnessStateName)
	if err != nil {
		return isolation.HarnessStateV1{}, err
	}
	state, err := isolation.ParseHarnessStateV1(content)
	if err != nil || state.ProjectID() != store.project || state.Environment() != store.environment {
		return isolation.HarnessStateV1{}, storageError(StorageFailureSchema, "wipe harness state")
	}
	return state, nil
}

// LoadLifetimeRecords exhaustively lists and generation-pins every immutable
// lifetime seed for this environment, then binds a single fresh read window.
func (store *WipeRuntimeStore) LoadLifetimeRecords(ctx context.Context, validUntil time.Time) ([]cleanup.LifetimeRecord, error) {
	prefix := "test/lifetime/" + store.environment + "/"
	names, err := store.list(ctx, prefix)
	if err != nil {
		return nil, err
	}
	records := make([]cleanup.LifetimeRecord, 0, len(names))
	for _, name := range names {
		runID, ok := lifetimeRunID(name, prefix)
		if !ok {
			return nil, storageError(StorageFailureSchema, "wipe lifetime object name")
		}
		content, descriptor, err := store.read(ctx, name)
		if err != nil {
			return nil, err
		}
		document, err := cleanup.ParseLifetimeRecordDocumentV1(content)
		if err != nil || document.ProjectID != store.project || document.RunID != runID {
			return nil, storageError(StorageFailureSchema, "wipe lifetime record")
		}
		observedAt := store.clock().UTC()
		if observedAt.IsZero() || !observedAt.Before(validUntil) {
			return nil, storageError(StorageFailureUnauthorized, "wipe lifetime freshness")
		}
		record, err := document.Bind(uint64(descriptor.Generation), observedAt, validUntil)
		if err != nil {
			return nil, storageError(StorageFailureSchema, "wipe lifetime binding")
		}
		records = append(records, record)
	}
	return records, nil
}

func lifetimeRunID(name, prefix string) (string, bool) {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".json") {
		return "", false
	}
	runID := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
	if strings.Contains(runID, "/") || isolation.ValidateRunID(runID) != nil {
		return "", false
	}
	want, err := control.LifetimeRecordObjectName(strings.TrimSuffix(strings.TrimPrefix(prefix, "test/lifetime/"), "/"), runID)
	return runID, err == nil && want.String() == name
}

// LoadHistory reconstructs the prior-run count and outstanding attempt counts
// only after every object under test/wipe/ has been read and cross-validated.
func (store *WipeRuntimeStore) LoadHistory(ctx context.Context) (cleanup.History, error) {
	history, _, err := store.loadHistory(ctx)
	return history, err
}

// VerifyFirstRunRecord proves the exact D-161 first-run postcondition from an
// exhaustive reread, independently of the Cloud Run execution result.
func (store *WipeRuntimeStore) VerifyFirstRunRecord(ctx context.Context, harnessIntegrity string) (cleanup.WipeRecordV1, error) {
	history, plans, err := store.loadHistory(ctx)
	if err != nil {
		return cleanup.WipeRecordV1{}, err
	}
	if history.PriorRuns != 1 || len(plans) != 1 || len(history.Outstanding) != 0 {
		return cleanup.WipeRecordV1{}, storageError(StorageFailureVerification, "wipe first-run history")
	}
	for _, record := range plans {
		if record.RunNumber != 1 || record.ProjectID != store.project || record.HarnessIntegritySHA256 != harnessIntegrity ||
			record.Disposition != cleanup.DispositionFirstRunObserveOnly || len(record.Deletions) != 0 {
			return cleanup.WipeRecordV1{}, storageError(StorageFailureVerification, "wipe first-run record")
		}
		return record, nil
	}
	return cleanup.WipeRecordV1{}, storageError(StorageFailureVerification, "wipe first-run record")
}

func (store *WipeRuntimeStore) loadHistory(ctx context.Context) (cleanup.History, map[string]cleanup.WipeRecordV1, error) {
	names, err := store.list(ctx, wipeRecordsPrefix)
	if err != nil {
		return cleanup.History{}, nil, err
	}
	plans := make(map[string]cleanup.WipeRecordV1)
	runs := make(map[uint64]struct{})
	deletions := make([]cleanup.DeletionRecordV1, 0)
	for _, name := range names {
		content, _, err := store.read(ctx, name)
		if err != nil {
			return cleanup.History{}, nil, err
		}
		if matches := wipePlanNamePattern.FindStringSubmatch(name); matches != nil {
			record, err := cleanup.ParseWipeRecordV1(content)
			if err != nil || record.ProjectID != store.project || planObjectName(record) != name {
				return cleanup.History{}, nil, storageError(StorageFailureSchema, "wipe plan record")
			}
			if _, duplicate := plans[record.IntegritySHA256]; duplicate {
				return cleanup.History{}, nil, storageError(StorageFailureSchema, "duplicate wipe plan")
			}
			if _, duplicate := runs[record.RunNumber]; duplicate {
				return cleanup.History{}, nil, storageError(StorageFailureSchema, "duplicate wipe run")
			}
			plans[record.IntegritySHA256] = record
			runs[record.RunNumber] = struct{}{}
			continue
		}
		if wipeDeletionPattern.MatchString(name) {
			record, err := cleanup.ParseDeletionRecordV1(content)
			if err != nil || deletionObjectName(record) != name {
				return cleanup.History{}, nil, storageError(StorageFailureSchema, "wipe deletion record")
			}
			deletions = append(deletions, record)
			continue
		}
		return cleanup.History{}, nil, storageError(StorageFailureSchema, "unknown wipe record")
	}
	for run := uint64(1); run <= uint64(len(runs)); run++ {
		if _, exists := runs[run]; !exists {
			return cleanup.History{}, nil, storageError(StorageFailureSchema, "wipe run gap")
		}
	}
	outstanding, err := validateWipeDeletionHistory(plans, deletions)
	if err != nil {
		return cleanup.History{}, nil, err
	}
	return cleanup.History{PriorRuns: uint64(len(runs)), Outstanding: outstanding}, plans, nil
}

func validateWipeDeletionHistory(plans map[string]cleanup.WipeRecordV1, records []cleanup.DeletionRecordV1) ([]cleanup.OutstandingDeletion, error) {
	type attemptKey struct {
		plan string
		seq  int
		try  uint32
	}
	type attemptState struct {
		issued cleanup.DeletionRecordV1
		final  cleanup.DeletionRecordV1
	}
	issued := make(map[attemptKey]cleanup.DeletionRecordV1)
	final := make(map[attemptKey]cleanup.DeletionRecordV1)
	attempts := make(map[string]map[uint32]attemptState)
	for _, record := range records {
		plan, exists := plans[record.PlanIntegrity]
		index := record.Deletion.Sequence - 1
		if !exists || index < 0 || index >= len(plan.Deletions) || plan.Deletions[index] != record.Deletion {
			return nil, storageError(StorageFailureSchema, "orphan wipe deletion")
		}
		key := attemptKey{plan: record.PlanIntegrity, seq: record.Deletion.Sequence, try: record.Deletion.Attempt}
		switch record.Status {
		case cleanup.DeletionIssued:
			if _, duplicate := issued[key]; duplicate {
				return nil, storageError(StorageFailureSchema, "duplicate issued deletion")
			}
			issued[key] = record
		case cleanup.DeletionDeleted, cleanup.DeletionFailed:
			if _, duplicate := final[key]; duplicate {
				return nil, storageError(StorageFailureSchema, "duplicate final deletion")
			}
			final[key] = record
		}
		canonicalKey, err := wipeDeletionCanonicalKey(record.Deletion)
		if err != nil {
			return nil, storageError(StorageFailureSchema, "wipe deletion identity")
		}
		byAttempt := attempts[canonicalKey]
		if byAttempt == nil {
			byAttempt = make(map[uint32]attemptState)
			attempts[canonicalKey] = byAttempt
		}
		state := byAttempt[record.Deletion.Attempt]
		if record.Status == cleanup.DeletionIssued {
			if state.issued.SchemaVersion != "" {
				return nil, storageError(StorageFailureSchema, "duplicate deletion attempt")
			}
			state.issued = record
		} else {
			if state.final.SchemaVersion != "" {
				return nil, storageError(StorageFailureSchema, "duplicate deletion outcome")
			}
			state.final = record
		}
		byAttempt[record.Deletion.Attempt] = state
	}
	for key, outcome := range final {
		intent, exists := issued[key]
		if !exists || !intent.IssuedAt.Equal(outcome.IssuedAt) {
			return nil, storageError(StorageFailureSchema, "final deletion without matching intent")
		}
	}
	result := make([]cleanup.OutstandingDeletion, 0, len(attempts))
	for name, byAttempt := range attempts {
		last := uint32(len(byAttempt))
		for attempt := uint32(1); attempt <= last; attempt++ {
			state, exists := byAttempt[attempt]
			if !exists || state.issued.SchemaVersion == "" {
				return nil, storageError(StorageFailureSchema, "wipe deletion attempt gap")
			}
			if attempt < last && state.final.Status != cleanup.DeletionFailed {
				return nil, storageError(StorageFailureSchema, "wipe deletion attempt progression")
			}
		}
		latest := byAttempt[last]
		if latest.final.Status != cleanup.DeletionDeleted {
			result = append(result, cleanup.OutstandingDeletion{CanonicalKey: name, Attempts: last})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].CanonicalKey < result[j].CanonicalKey })
	return result, nil
}

func wipeDeletionCanonicalKey(deletion cleanup.PlannedDeletionV1) (string, error) {
	kind := isolation.ResourceKind("")
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		kind = isolation.ComputeInstanceKind
	case isolation.CleanupComputeDisks:
		kind = isolation.ComputeDiskKind
	case isolation.CleanupComputeFirewalls:
		kind = isolation.ComputeFirewallKind
	default:
		return "", cleanup.ErrInvalidWipeRecord
	}
	return isolation.CanonicalTargetKey(isolation.ResourceIdentity{
		Project: deletion.Project, Service: isolation.ComputeServiceName, Kind: kind,
		Scope: deletion.Scope, Location: deletion.Location, Name: deletion.Name,
	})
}

func (store *WipeRuntimeStore) RecordPlan(ctx context.Context, record cleanup.WipeRecordV1) error {
	content, err := record.CanonicalJSON()
	if err != nil || record.ProjectID != store.project {
		return storageError(StorageFailureInvalid, "wipe plan record")
	}
	return store.create(ctx, planObjectName(record), content)
}

func (store *WipeRuntimeStore) RecordDeletion(ctx context.Context, record cleanup.DeletionRecordV1) error {
	content, err := record.CanonicalJSON()
	if err != nil {
		return storageError(StorageFailureInvalid, "wipe deletion record")
	}
	return store.create(ctx, deletionObjectName(record), content)
}

func planObjectName(record cleanup.WipeRecordV1) string {
	return fmt.Sprintf("test/wipe/plans/%020d-%s.json", record.RunNumber, record.IntegritySHA256)
}

func deletionObjectName(record cleanup.DeletionRecordV1) string {
	return fmt.Sprintf("test/wipe/deletions/%s/%010d-%010d-%s.json", record.PlanIntegrity,
		record.Deletion.Sequence, record.Deletion.Attempt, record.Status)
}

func (store *WipeRuntimeStore) list(ctx context.Context, prefix string) ([]string, error) {
	names, err := store.googleList(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if len(names) > maxWipeStoreObjects {
		return nil, storageError(StorageFailureSchema, "wipe object listing")
	}
	sort.Strings(names)
	for index, name := range names {
		if !strings.HasPrefix(name, prefix) || index > 0 && name == names[index-1] {
			return nil, storageError(StorageFailureSchema, "wipe object listing")
		}
	}
	return names, nil
}

func (store *WipeRuntimeStore) read(ctx context.Context, name string) ([]byte, control.ObjectDescriptor, error) {
	if !store.allowedReadName(name) {
		return nil, control.ObjectDescriptor{}, storageError(StorageFailureUnauthorized, "wipe object read")
	}
	described, err := store.googleDescribe(ctx, name)
	if err != nil {
		return nil, control.ObjectDescriptor{}, err
	}
	descriptor, exists, err := parseObjectDescriptor(described, store.bucket, name)
	if err != nil || !exists {
		if err != nil {
			return nil, control.ObjectDescriptor{}, err
		}
		return nil, control.ObjectDescriptor{}, control.ErrObjectNotFound
	}
	content, err := store.googleMedia(ctx, name, int64(descriptor.Generation))
	if err != nil {
		return nil, control.ObjectDescriptor{}, err
	}
	if !descriptor.MatchesContent(content) {
		return nil, control.ObjectDescriptor{}, storageError(StorageFailureSchema, "wipe object checksum")
	}
	return content, descriptor, nil
}

func (store *WipeRuntimeStore) create(ctx context.Context, name string, content []byte) error {
	if !strings.HasPrefix(name, wipeRecordsPrefix) || len(content) == 0 || len(content) > storageStdoutLimit {
		return storageError(StorageFailureUnauthorized, "wipe object create")
	}
	if err := store.googleCreate(ctx, name, content); err != nil {
		return err
	}
	read, _, err := store.read(ctx, name)
	if err != nil || !bytes.Equal(read, content) {
		return storageError(StorageFailureSchema, "wipe object create verification")
	}
	return nil
}

func (store *WipeRuntimeStore) allowedReadName(name string) bool {
	return name == wipeHarnessStateName || strings.HasPrefix(name, "test/lifetime/"+store.environment+"/") ||
		strings.HasPrefix(name, wipeRecordsPrefix)
}

var _ cleanup.Journal = (*WipeRuntimeStore)(nil)
