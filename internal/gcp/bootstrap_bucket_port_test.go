// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func bootstrapBucketPortFixture(
	t *testing.T,
	scenario string,
) (*BootstrapBucketPort, *gcloudStorageFake, control.BootstrapEnvelopeV2, *time.Time) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	current := &now
	read, _ := testReadClient(t, scenario, 5*time.Second)
	read.clock = func() time.Time { return *current }
	read.evidenceTTL = 2 * time.Minute
	storage, fake := testStorageClient(t)
	storage.clock = func() time.Time { return *current }
	port, err := NewBootstrapBucketPort(BootstrapBucketPortOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read, Storage: storage,
		Clock: func() time.Time { return *current },
	})
	if err != nil {
		t.Fatalf("NewBootstrapBucketPort() = %v", err)
	}
	return port, fake, envelope, current
}

func TestBootstrapBucketPortUsesOnePairedObservationAndCreatesExactAuditBucket(t *testing.T) {
	port, fake, _, _ := bootstrapBucketPortFixture(t, "empty-buckets")
	audit, err := port.ObserveExactAuditBucket(context.Background())
	if err != nil {
		t.Fatalf("ObserveExactAuditBucket() = %v", err)
	}
	controlBucket, err := port.ObserveExactControlBucket(context.Background())
	if err != nil {
		t.Fatalf("ObserveExactControlBucket() = %v", err)
	}
	if audit.Exists || controlBucket.Exists || audit.Revision != controlBucket.Revision ||
		!audit.ObservedAt.Equal(controlBucket.ObservedAt) || !audit.ValidUntil.Equal(controlBucket.ValidUntil) {
		t.Fatalf("audit = %#v; control = %#v", audit, controlBucket)
	}
	descriptor, err := port.CreateExactAuditBucket(context.Background())
	if err != nil {
		t.Fatalf("CreateExactAuditBucket() = %v", err)
	}
	if descriptor.Identity != portIdentity(port, true) || descriptor.Metageneration <= 0 ||
		descriptor.Fingerprint != port.resource.DesiredStateFingerprint {
		t.Fatalf("descriptor = %#v", descriptor)
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "create") != 1 {
		t.Fatalf("calls = %#v", fake.calls)
	}
}

func TestBootstrapBucketPortRequiresBothFreshObservationsBeforeCreate(t *testing.T) {
	port, fake, _, _ := bootstrapBucketPortFixture(t, "empty-buckets")
	if _, err := port.ObserveExactAuditBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := port.CreateExactAuditBucket(context.Background()); !errors.Is(err, ErrBootstrapBucketPortRejected) {
		t.Fatalf("CreateExactAuditBucket() = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("unpaired observation reached storage provider: %#v", fake.calls)
	}
}

func TestPreclaimAuditSessionCannotUsePostClaimOperations(t *testing.T) {
	port, fake, _, now := bootstrapBucketPortFixture(t, "empty-buckets")
	if _, err := port.ObserveExactAuditBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	preflight := port.preflight
	authorization := StorageMutationAuthorization{
		PlanDocumentSHA256: port.envelope.PlanDocumentSHA256, PlanV1Hash: port.envelope.PlanV1Hash,
		EnvelopeBindingSHA256: port.envelope.EnvelopeBindingSHA256, OperationID: port.envelope.OperationID,
		StepID: port.intent.StepID, Attempt: 1, ExecutingIdentity: port.intent.ExecutingIdentity,
		ObservationRevision: preflight.Revision(), ObservedAt: preflight.ObservedAt(), ValidUntil: preflight.ValidUntil(),
		AuthorizationValidUntil: port.plan.Binding().ValidUntil, Now: *now,
	}
	session, err := port.storage.authorizePreclaimAuditBootstrap(
		authorization, port.intent, []bootstrap.DesiredResource{port.resource},
		StorageTarget{Account: port.envelope.ApprovingHuman, Configuration: port.configuration},
	)
	if err != nil {
		t.Fatal(err)
	}
	identity := portIdentity(port, true)
	if err := session.ConfigureArchiveLifecycle(context.Background(), identity); err == nil {
		t.Fatal("preclaim session configured lifecycle")
	}
	object, err := control.BootstrapEnvelopeObjectName(port.envelope.Environment, port.envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.UploadCreateOnly(context.Background(), identity, object, []byte(`{}`)); err == nil {
		t.Fatal("preclaim session uploaded an object")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("post-claim operation reached provider: %#v", fake.calls)
	}
}

func TestBootstrapBucketPortRefusesObservedControlBucketBeforeCreate(t *testing.T) {
	port, fake, _, _ := bootstrapBucketPortFixture(t, "valid")
	if _, err := port.ObserveExactAuditBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	controlBucket, err := port.ObserveExactControlBucket(context.Background())
	if err != nil || !controlBucket.Exists {
		t.Fatalf("control observation = %#v, %v", controlBucket, err)
	}
	if _, err := port.CreateExactAuditBucket(context.Background()); !errors.Is(err, ErrBootstrapBucketPortRejected) {
		t.Fatalf("CreateExactAuditBucket() = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("existing control bucket reached storage provider: %#v", fake.calls)
	}
}

func TestBootstrapBucketPortRejectsStalePairedObservationBeforeCreate(t *testing.T) {
	port, fake, _, now := bootstrapBucketPortFixture(t, "empty-buckets")
	if _, err := port.ObserveExactAuditBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := port.ObserveExactControlBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	*now = port.preflight.ValidUntil()
	if _, err := port.CreateExactAuditBucket(context.Background()); !errors.Is(err, ErrBootstrapBucketPortRejected) {
		t.Fatalf("CreateExactAuditBucket() = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("stale observation reached storage provider: %#v", fake.calls)
	}
}

func portIdentity(port *BootstrapBucketPort, audit bool) control.BucketIdentity {
	name := port.configuration.ControlBucket()
	if audit {
		name = port.configuration.AuditBucket()
	}
	return control.BucketIdentity{Name: name, Project: port.configuration.Project(), Location: port.configuration.Region()}
}
