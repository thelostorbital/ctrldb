// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

func TestOriginalMaintenanceHostAccessKeepsSeparateHostAndLoginKeys(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, _, _ := originalMaintenanceFixture(t)
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, loginPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssh.NewSignerFromKey(loginPrivate)
	if err != nil {
		t.Fatal(err)
	}
	c := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
	access := hosttransport.Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: b.boot.grant.SessionKeySHA256(), HostKey: host.PublicKey(), Signer: login, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second), ControlRead: &target}
	if !originalMaintenanceHostAccessMatches(b, access, time.Now().UTC()) {
		t.Fatal("distinct original host and OS Login keys refused")
	}
	access.ControlRead.InstanceID = "999"
	if originalMaintenanceHostAccessMatches(b, access, time.Now().UTC()) {
		t.Fatal("changed original host target accepted")
	}
}

func TestOriginalVMMaintenancePreviewOnlyFinalizesMatchingFreshDraft(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, fixture, fixtureNow := originalMaintenanceFixture(t)
	u, month := growthMonthlyWorkloadForSource(t, b.source, fixtureNow)
	shape, catalogs := growthMonthlyCatalogFixture(t, b.source, u, month, fixtureNow)
	shape.ValidUntil = fixtureNow.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = fixtureNow.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(b.source, shape, u, catalogs, b.source.data.SizeGiB, b.source.data.SizeGiB+1, month, fixtureNow)
	if err != nil {
		t.Fatal("priced workload", err)
	}
	monthly = bindGrowthCostFixture(t, b.source, monthly, fixtureNow, time.Hour)
	cost, err := prepareOriginalVMMaintenanceCost(b, monthly, time.Now().UTC())
	if err != nil {
		t.Fatal("modeled price", err)
	}
	clock := func() time.Time { return time.Now().UTC() }
	reads := vmMaintenancePreviewReads{
		recovery: func(_ context.Context, draft *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
			at := clock()
			return originalVMMaintenanceRecovery{draft.digest, b.sourceSHA, b.recovery.digest, backupHash([]byte("route")), backupHash([]byte("protection")), at, at.Add(time.Minute)}, nil
		},
		host: func(context.Context) error { return nil },
		compute: func(_ context.Context, draft *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error) {
			at := clock()
			return originalVMMaintenanceCompute{draft.digest, backupHash([]byte("instance")), HostDiskCapacityBinding{HostDiskBinding{b.source.host, at, at.Add(time.Minute)}, b.source.boot, b.source.data}, at, at.Add(time.Minute)}, nil
		},
		quiescence: func(context.Context, *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
			return originalMaintenanceQuietPreview(t, b), nil
		},
	}
	got, err := observeOriginalVMMaintenancePreview(context.Background(), b, fixture.OperationID, "stop", cost, clock, 5*time.Minute, reads)
	if err != nil || !got.review.ValidAt(clock()) || !clock().Before(got.evidenceUntil) ||
		got.review.ServiceEvidenceSHA256 == originalMaintenancePreviewHash || got.review.ResourceObservationSHA256 == originalMaintenancePreviewHash ||
		got.review.Cost != cost.cost || got.review.Instance != fixture.Instance {
		t.Fatal("final review did not preserve the draft and fresh evidence", err)
	}
	parsed, err := provision.ParseVMMaintenanceReview(got.JSON())
	if err != nil || parsed.ResourceObservationSHA256 != got.review.ResourceObservationSHA256 {
		t.Fatal("noncanonical final review", err)
	}
	var evidence struct {
		ReviewSHA256, DraftSHA256, SourceSHA256, RecoveryRecordsSHA256 string
		ResourceObservationSHA256, ServiceEvidenceSHA256               string
		ResourceObservation                                            json.RawMessage
		ValidUntil                                                     time.Time
	}
	if json.Unmarshal(got.EvidenceJSON(), &evidence) != nil || evidence.ReviewSHA256 != backupHash(got.JSON()) ||
		evidence.DraftSHA256 == evidence.ReviewSHA256 || evidence.SourceSHA256 != b.sourceSHA ||
		evidence.RecoveryRecordsSHA256 != b.recoveryRecordsSHA || evidence.ResourceObservationSHA256 != backupHash(evidence.ResourceObservation) ||
		evidence.ServiceEvidenceSHA256 != got.review.ServiceEvidenceSHA256 || evidence.ValidUntil != got.evidenceUntil ||
		!bytes.Equal(got.RunningForecastJSON(), cost.RunningJSON()) || !bytes.Equal(got.RetainedForecastJSON(), cost.RetainedJSON()) {
		t.Fatal("preview evidence omitted or extended review inputs")
	}
	copyJSON := got.EvidenceJSON()
	copyJSON[0] = '!'
	if got.EvidenceJSON()[0] != '{' {
		t.Fatal("evidence alias")
	}
	approvedAt := time.Now().UTC()
	reviewSHA, err := got.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := got.PrepareApproval(got.review.OperationID, got.review.Account, reviewSHA, got.review.Environment, approvedAt)
	if err != nil || !approval.ValidAt(approvedAt) || !bytes.Equal(approval.PlanJSON(), got.JSON()) {
		t.Fatal("exact preview consent refused", err)
	}
	for _, fault := range []string{"operation", "account", "digest", "environment", "backdated", "expired", "review", "evidence", "running forecast", "retained forecast", "resource observation"} {
		t.Run("consent "+fault, func(t *testing.T) {
			candidate := got
			op, account, digest, environment, at := got.review.OperationID, got.review.Account, reviewSHA, got.review.Environment, approvedAt
			switch fault {
			case "operation":
				op = fixture.ApplyOperationID
			case "account":
				account = "other@example.invalid"
			case "digest":
				digest = originalMaintenancePreviewHash
			case "environment":
				environment = "other"
			case "backdated":
				at = got.review.CreatedAt.Add(-time.Second)
			case "expired":
				candidate.evidenceUntil = approvedAt
			case "review":
				candidate.document = bytes.Clone(got.document)
				candidate.document[0] = '!'
			case "evidence":
				candidate.evidence = bytes.Clone(got.evidence)
				candidate.evidence[0] = '!'
			case "running forecast":
				candidate.cost.running = bytes.Clone(got.cost.running)
				candidate.cost.running[0] = '!'
			case "retained forecast":
				candidate.cost.retained = bytes.Clone(got.cost.retained)
				candidate.cost.retained[0] = '!'
			case "resource observation":
				var evidence vmMaintenancePreviewEvidence
				if json.Unmarshal(got.evidence, &evidence) != nil {
					t.Fatal("evidence fixture")
				}
				evidence.ResourceObservation = json.RawMessage(`{}`)
				candidate.evidence, _ = json.Marshal(evidence)
			}
			if bound, err := candidate.PrepareApproval(op, account, digest, environment, at); err == nil || bound.JSON() != nil {
				t.Fatal("invalid preview consent admitted", fault)
			}
		})
	}
	for _, fault := range []string{"cancel", "operation", "action", "cost", "recovery", "foreign recovery", "compute", "foreign VM", "host", "host tamper"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			candidateCost := cost
			op, action := "op-8888888888888888", "stop"
			calls := 0
			candidate := reads
			originalRecovery, originalCompute, originalHost := candidate.recovery, candidate.compute, candidate.quiescence
			candidate.recovery = func(ctx context.Context, h *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
				calls++
				if fault == "recovery" {
					return originalVMMaintenanceRecovery{}, errors.New("provider denied")
				}
				result, err := originalRecovery(ctx, h)
				if fault == "foreign recovery" {
					result.recoverySHA = backupHash([]byte("foreign"))
				}
				return result, err
			}
			candidate.compute = func(ctx context.Context, h *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error) {
				calls++
				if fault == "compute" {
					return originalVMMaintenanceCompute{}, errors.New("provider denied")
				}
				result, err := originalCompute(ctx, h)
				if fault == "foreign VM" {
					result.capacity.attachment.target.Instance.ID = "999"
				}
				return result, err
			}
			candidate.quiescence = func(ctx context.Context, basis *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
				calls++
				if fault == "host" {
					return originalVMMaintenanceQuiescence{}, errors.New("host denied")
				}
				result, err := originalHost(ctx, basis)
				if fault == "host tamper" {
					result.document = bytes.Clone(result.document)
					result.document[0] = '!'
				}
				return result, err
			}
			switch fault {
			case "cancel":
				cancel()
			case "operation":
				op = fixture.ApplyOperationID
			case "action":
				action = "reset"
			case "cost":
				candidateCost.cost.RunningMonthlyMicros++
			}
			if result, err := observeOriginalVMMaintenancePreview(ctx, b, op, action, candidateCost, clock, 5*time.Minute, candidate); err == nil || result.JSON() != nil {
				t.Fatal("invalid preview accepted", fault)
			}
			if (fault == "cancel" || fault == "operation" || fault == "action" || fault == "cost") && calls != 0 {
				t.Fatal("invalid draft dispatched provider reads", fault)
			}
		})
	}
	input := vmMaintenanceWorkloadInput{"OriginalVMMaintenanceWorkloadInputV1", b.source.inputs.Account, b.source.inputs.Project, b.source.approval.Scope().OperationID, month, u}
	raw := growthSourceJSON(t, input)
	if parsed, err := parseVMMaintenanceWorkloadInput(raw); err != nil || parsed.ApplyOperationID != input.ApplyOperationID {
		t.Fatal("canonical maintenance workload rejected", err)
	}
	var wire map[string]json.RawMessage
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("workload fixture")
	}
	wire["unknown"] = json.RawMessage(`true`)
	if _, err := parseVMMaintenanceWorkloadInput(growthSourceJSON(t, wire)); err == nil {
		t.Fatal("unknown workload field accepted")
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if _, err := c.ReviewOriginalVMMaintenance(context.Background(), OriginalVMMaintenancePreviewOptions{}); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid public preview dispatched SDK commands")
	}
	malformed := OriginalVMMaintenancePreviewOptions{Directory: b.source.directory, Account: b.source.inputs.Account,
		Project: b.source.inputs.Project, ApplyOperationID: b.source.approval.Scope().OperationID,
		RecoveryOperationID: b.recovery.review.OperationID, OperationID: fixture.OperationID,
		Action: "stop", WorkloadJSON: []byte(`{}`)}
	if _, err := c.ReviewOriginalVMMaintenance(context.Background(), malformed); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("malformed workload dispatched SDK commands")
	}
	c.clock = func() time.Time { return fixtureNow }
	malformed.WorkloadJSON = raw
	if _, err := c.ReviewOriginalVMMaintenance(context.Background(), malformed); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("missing original-host credential dispatched SDK commands")
	}
}
