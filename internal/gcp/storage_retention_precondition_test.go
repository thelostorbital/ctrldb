// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type retentionConflictRunner struct{ provider *gcloudStorageFake }

func (boundary retentionConflictRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if strings.Contains(strings.Join(request.Arguments, " "), "--retention-period=") {
		boundary.provider.mutex.Lock()
		bucket := boundary.provider.buckets[storageTestAudit]
		bucket.state["retention_period"] = int64(2 * control.AuditRetentionSeconds)
		bucket.state["metageneration"] = bucket.state["metageneration"].(int) + 1
		boundary.provider.mutex.Unlock()
	}
	return boundary.provider.Run(ctx, request)
}

func TestRetentionConfigurationNeverOverwritesConcurrentPolicy(t *testing.T) {
	plan, port, fake, _, _ := bootstrapStorageLifecycleFixture(t)
	step := "k1b-audit-retention-lock"
	expected := intentExpectedObservations(t, port.envelope, step)
	_, _, _, observed, err := port.ObserveIntent(context.Background(), step, expected)
	if err != nil {
		t.Fatal(err)
	}
	claim := verifiedClaimForStep(t, plan, port.envelope, step, port.observations[step].preflight, observed)
	setStorageRunner(t, port.storage, retentionConflictRunner{provider: fake})
	_, err = port.ExecuteClaimedStep(context.Background(), claim)
	var storageErr *StorageError
	if !errors.As(err, &storageErr) || storageErr.Kind() != StorageFailurePrecondition {
		t.Fatalf("conflict not refused: %v", err)
	}
	if fake.buckets[storageTestAudit].state["retention_period"] != int64(2*control.AuditRetentionSeconds) {
		t.Fatal("concurrent longer policy weakened")
	}
	if countStorageFlag(fake.calls, "--retention-period="+strconv.FormatInt(control.AuditRetentionSeconds, 10)+"s") != 1 {
		t.Fatal("retention conflict retried")
	}
	if countStorageFlag(fake.calls, "--lock-retention-period") != 0 {
		t.Fatal("locked after failed conditional configuration")
	}
}

func TestRetentionConfigurationRefusesExistingPolicyWithoutMutation(t *testing.T) {
	plan, port, fake, _, now := bootstrapStorageLifecycleFixture(t)
	claim := verifiedClaimForStep(t, plan, port.envelope, "k1b-audit-retention-lock", verifiedClaimPreflight(t, *now))
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, storageTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	fake.buckets[storageTestAudit].state["retention_period"] = int64(2 * control.AuditRetentionSeconds)
	before := countStorageCommand(fake.calls, "storage", "buckets", "update")
	if err := session.ConfigureRetention(context.Background(), auditIdentity(), control.AuditRetentionSeconds); err == nil {
		t.Fatal("existing policy admitted")
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "update") != before {
		t.Fatal("existing policy mutated")
	}
}
