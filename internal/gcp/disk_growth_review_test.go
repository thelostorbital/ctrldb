// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthReviewFixtureInputs struct {
	basis      *diskGrowthBasis
	operation  string
	next       int64
	capacity   HostDiskCapacityBinding
	available  diskGrowthAvailability
	protection diskGrowthProtection
	monthly    diskGrowthMonthlyCost
	workload   growthMonthlyWorkload
	month, now time.Time
}

func growthReviewFixture(t *testing.T) growthReviewFixtureInputs {
	t.Helper()
	source, recoveryOp, now := growthRecoveryFixture(t)
	growthRecoveryProtection(t, source)
	growthInitialBucketRecords(t, source)
	growthOriginalBootRecords(t, source)
	growthOriginalSecretRecords(t, source)
	growthOriginalRouterRecords(t, source)
	basis, err := readDiskGrowthBasis(source.directory, source.approval.Scope().OperationID, recoveryOp, now)
	if err != nil {
		t.Fatal(err)
	}
	source, r := basis.source, basis.recovery
	target := r.storageTarget(source)
	snapshot := growthStorageSnapshot{growthStorageTarget: target, Schema: "GrowthRecoveryStorageV1", BucketState: growthStorageBucket{Name: target.Bucket, Generation: target.Generation, ProjectNumber: target.ProjectNumber, Metageneration: "1", CreatedAt: target.CreatedAt}, Objects: append([]RestoreObject(nil), r.originalObjects...)}
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	available, err := observeGrowthAvailability(context.Background(), source, r, func() time.Time { return now }, 40*time.Second, growthAvailabilityReads{
		storage:  func(context.Context, growthStorageTarget) (growthStorageSnapshot, error) { return snapshot, nil },
		metadata: func(context.Context, RestoreObject) ([]byte, error) { return bytes.Clone(metadata), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	protection, err := observeGrowthProtection(context.Background(), source, func() time.Time { return now }, 20*time.Second, func(_ context.Context, account string, request BackupConfigurationRequest) (BackupAccessObservation, error) {
		binding, err := backupConfigurationRequestBinding(request)
		raw := []byte(`{"synthetic":"access"}`)
		return BackupAccessObservation{data: raw, hash: backupHash(raw), requestSHA256: binding, account: account, observedAt: now, validUntil: now.Add(time.Minute)}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	u, month := growthMonthlyWorkloadForSource(t, source, now)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	next := source.data.SizeGiB + 25
	monthly, err := priceDiskGrowthMonthly(source, shape, u, catalogs, source.data.SizeGiB, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	monthly = bindGrowthCostFixture(t, source, monthly, now, time.Minute)
	capacity := HostDiskCapacityBinding{HostDiskBinding{source.host, now, now.Add(45 * time.Second)}, source.boot, source.data}
	operation := "op-9999999999999999"
	return growthReviewFixtureInputs{basis, operation, next, capacity, available, protection, monthly, u, month, now}
}

func TestDiskGrowthReviewAssemblesOnlyMatchingFreshEvidence(t *testing.T) {
	fixture := growthReviewFixture(t)
	basis, operation, next, capacity, available, protection, monthly, now := fixture.basis, fixture.operation, fixture.next, fixture.capacity, fixture.available, fixture.protection, fixture.monthly, fixture.now
	source, r := basis.source, basis.recovery
	recoveryOp := r.review.OperationID
	got, err := assembleDiskGrowthReview(basis, operation, next, capacity, available, protection, monthly, now)
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseDiskGrowthReview(got.JSON())
	// Consent lasts the review window, bounded by the recovery rehearsal; the
	// one-minute fixture quote bounds only evidence (owner decision, 5 Dec 2026).
	consent := now.Add(provision.DiskGrowthReviewValidity)
	if r.validUntil.Before(consent) {
		consent = r.validUntil
	}
	if err != nil || review.ValidUntil != consent || review.RecoverySHA256 != r.digest || review.Cost.CurrentForecastSHA256 != backupHash(got.cost.CurrentJSON()) || review.Cost.IncrementForecastSHA256 != backupHash(got.cost.IncrementJSON()) || review.DataDisk.ID != source.host.Data.ID || review.FilesystemUUID != source.volume.FilesystemUUID {
		t.Fatal("review binding", err)
	}
	var evidenceWindow struct{ ValidUntil time.Time }
	if json.Unmarshal(got.EvidenceJSON(), &evidenceWindow) != nil || evidenceWindow.ValidUntil != now.Add(20*time.Second) || got.evidenceUntil != evidenceWindow.ValidUntil || !review.ValidAt(now.Add(46*time.Second)) || review.ValidAt(review.ValidUntil) {
		t.Fatal("consent and transient evidence lifetimes conflated")
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(got.JSON(), operation, source.inputs.Account, digest, review.Environment, now)
	if err != nil {
		t.Fatal("review cannot be approved", err)
	}
	approved, err := approval.ReviewedDiskGrowth()
	if err != nil || approved.Cost != review.Cost || approval.ValidUntil() != review.ValidUntil {
		t.Fatal("approval changed review", err)
	}
	var receipt struct{ ReviewSHA256, SourceSHA256, RecoveryRecordsSHA256, MonthlyCostSHA256 string }
	if json.Unmarshal(got.EvidenceJSON(), &receipt) != nil || receipt.ReviewSHA256 != digest || receipt.SourceSHA256 != basis.sourceSHA || receipt.RecoveryRecordsSHA256 != basis.recoveryRecordsSHA || receipt.MonthlyCostSHA256 != monthly.documentSHA {
		t.Fatal("missing evidence linkage")
	}
	raw, proof := got.JSON(), got.EvidenceJSON()
	raw[0] = '!'
	proof[0] = '!'
	if !json.Valid(got.JSON()) || !json.Valid(got.EvidenceJSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"nil basis", "stale recovery", "source digest", "recovery records digest", "same apply op", "same recovery op", "invalid op", "shrink", "foreign VM", "boot changed", "type changed", "unproven previous growth", "capacity expired", "capacity future", "availability source", "availability recovery", "availability expired", "availability future", "availability beyond recovery", "missing files", "wrong PITR point", "wrong base", "wrong bucket", "wrong generation", "wrong project number", "wrong bucket creation", "protection source", "protection request", "protection expired", "protection future", "corrupt access", "missing cost inventory", "wrong cost size"} {
		t.Run(fault, func(t *testing.T) {
			b := *basis
			recovery := *r
			b.recovery = &recovery
			c, a, p, m, op, n := capacity, available, protection, monthly, operation, next
			bp := &b
			switch fault {
			case "nil basis":
				bp = nil
			case "stale recovery":
				recovery.validUntil = now
			case "source digest":
				b.sourceSHA = ""
			case "recovery records digest":
				b.recoveryRecordsSHA = ""
			case "same apply op":
				op = source.approval.Scope().OperationID
			case "same recovery op":
				op = recoveryOp
			case "invalid op":
				op = "arbitrary"
			case "shrink":
				n = source.data.SizeGiB
			case "foreign VM":
				c.attachment.target.Instance.ID = "999"
			case "boot changed":
				c.boot.SizeGiB++
			case "type changed":
				c.data.Type = "pd-ssd"
			case "unproven previous growth":
				c.data.SizeGiB++
			case "capacity expired":
				c.attachment.validUntil = now
			case "capacity future":
				c.attachment.observedAt = now.Add(time.Second)
			case "availability source":
				a.SourceSHA256 = ""
			case "availability recovery":
				a.RecoverySHA256 = ""
			case "availability expired":
				a.ValidUntil = now
			case "availability future":
				a.ObservedAt = now.Add(time.Second)
			case "availability beyond recovery":
				a.ValidUntil = recovery.validUntil.Add(time.Second)
			case "missing files":
				a.Route.Files = nil
			case "wrong PITR point":
				a.Route.Point++
			case "wrong base":
				a.Route.Base.Seconds++
			case "wrong bucket":
				a.Route.Bucket.Name = "foreign-bucket"
			case "wrong generation":
				a.Route.Bucket.Generation = "999"
			case "wrong project number":
				a.Route.Bucket.ProjectNumber = "999"
			case "wrong bucket creation":
				a.Route.Bucket.CreatedAt = now.Format(time.RFC3339Nano)
			case "protection source":
				p.SourceSHA256 = ""
			case "protection request":
				p.RequestSHA256 = ""
			case "protection expired":
				p.ValidUntil = now
			case "protection future":
				p.ObservedAt = now.Add(time.Second)
			case "corrupt access":
				p.Access.hash = ""
			case "missing cost inventory":
				m.retained = nil
			case "wrong cost size":
				m.newGiB++
			}
			if result, err := assembleDiskGrowthReview(bp, op, n, c, a, p, m, now); err == nil || result.JSON() != nil || result.EvidenceJSON() != nil {
				t.Fatal("unmatched evidence assembled")
			}
		})
	}
}
