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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

func TestOriginalVMMaintenanceAdmissionRequiresCurrentApprovedPriceRecoveryVMAndHost(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, fixture, fixtureNow := originalMaintenanceFixture(t)
	s := b.source
	u, month := growthMonthlyWorkloadForSource(t, s, fixtureNow)
	shape, catalogs := growthMonthlyCatalogFixture(t, s, u, month, fixtureNow)
	shape.ValidUntil = fixtureNow.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = fixtureNow.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(s, shape, u, catalogs, s.data.SizeGiB, s.data.SizeGiB+1, month, fixtureNow)
	if err != nil {
		t.Fatal("modeled workload", err)
	}
	monthly = bindGrowthCostFixture(t, s, monthly, fixtureNow, time.Hour)
	cost, err := prepareOriginalVMMaintenanceCost(b, monthly, time.Now().UTC())
	if err != nil {
		t.Fatal("priced scenarios", err)
	}
	draft, err := prepareOriginalVMMaintenanceDraft(b, fixture.OperationID, "stop", cost, time.Now().UTC())
	if err != nil {
		t.Fatal("historical draft", err)
	}
	review := draft.review
	review.ServiceEvidenceSHA256 = strings.Repeat("a", 64)
	review.ResourceObservationSHA256 = backupHash([]byte("original consent-time snapshot"))
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareVMMaintenanceApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal("approved original review", err)
	}
	h, err := readOriginalVMMaintenanceHistory(s.directory, raw, time.Now().UTC())
	if err != nil {
		t.Fatal("original history", err)
	}
	clock := func() time.Time { return time.Now().UTC() }
	// The provider check runs its reads concurrently, so stages are recorded
	// under a lock.
	var callsMu sync.Mutex
	record := func(calls *[]string, stage string) {
		callsMu.Lock()
		defer callsMu.Unlock()
		*calls = append(*calls, stage)
	}
	reads := func(calls *[]string) vmMaintenanceAdmissionReads {
		mark := func(stage string) { record(calls, stage) }
		return vmMaintenanceAdmissionReads{
			cost: func(_ context.Context, got *originalVMMaintenanceHistory, workload growthMonthlyWorkload, gotMonth time.Time) (originalVMMaintenanceCost, error) {
				mark("cost")
				if got.digest != h.digest || !gotMonth.Equal(month) || workload.CopyBytes != u.CopyBytes {
					return originalVMMaintenanceCost{}, errors.New("workload swap")
				}
				return cost, nil
			},
			recovery: func(_ context.Context, got *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
				mark("recovery")
				at := clock()
				return originalVMMaintenanceRecovery{got.digest, b.sourceSHA, b.recovery.digest, backupHash([]byte("current route")), backupHash([]byte("current protection")), at, at.Add(time.Minute)}, nil
			},
			host: func(context.Context) error {
				mark("credential")
				return nil
			},
			compute: func(_ context.Context, got *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error) {
				mark("compute")
				at := clock()
				return originalVMMaintenanceCompute{got.digest, backupHash([]byte("current instance")), HostDiskCapacityBinding{HostDiskBinding{b.source.host, at, at.Add(time.Minute)}, b.source.boot, b.source.data}, at, at.Add(time.Minute)}, nil
			},
			quiescence: func(context.Context, *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
				mark("host")
				return originalMaintenanceQuietPreview(t, b), nil
			},
		}
	}
	var calls []string
	provider, err := observeOriginalVMMaintenanceProviderBoundary(context.Background(), h, approval, cost.RunningJSON(), cost.RetainedJSON(), clock, 5*time.Minute, false, reads(&calls))
	providerRaw, marshalErr := json.Marshal(provider)
	parsedProvider, parseErr := vmmaintenance.ParseProviderBoundary(providerRaw, clock())
	if err != nil || marshalErr != nil || parseErr != nil || parsedProvider != provider ||
		!provider.Matches(h.digest, approval.Scope().EnvelopeSHA256, b.recovery.digest, clock()) ||
		provider.RecoveryRouteSHA256 != backupHash([]byte("current route")) || provider.ComputeSHA256 != backupHash([]byte("current instance")) ||
		strings.Join(slices.Sorted(slices.Values(calls)), ",") != "compute,cost,recovery" {
		t.Fatal("fresh provider boundary missing or attempted to reacquire the host gate", err, calls)
	}
	// A restart renews its host request after the slow reads and just before
	// the VM read that starts the one-minute validity (live attempt 176); a
	// failed renewal refuses the check before the VM read.
	for _, renewal := range []error{nil, errors.New("renewal refused")} {
		calls = nil
		hooked := reads(&calls)
		hooked.beforeVMRead = func() error { record(&calls, "renew"); return renewal }
		result, err := observeOriginalVMMaintenanceProviderBoundary(context.Background(), h, approval, cost.RunningJSON(), cost.RetainedJSON(), clock, 5*time.Minute, false, hooked)
		callsMu.Lock()
		got := slices.Clone(calls)
		callsMu.Unlock()
		if renewal == nil {
			if err != nil || len(got) != 4 || strings.Join(slices.Sorted(slices.Values(got[:2])), ",") != "cost,recovery" || got[2] != "renew" || got[3] != "compute" ||
				!result.Matches(h.digest, approval.Scope().EnvelopeSHA256, b.recovery.digest, clock()) {
				t.Fatal("renewal not placed just before the VM read", err, got)
			}
		} else if err == nil || result != (vmmaintenance.ProviderBoundary{}) || slices.Contains(got, "compute") {
			t.Fatal("failed renewal reached the VM read", err, got)
		}
	}
	calls = nil
	receipt, until, err := observeOriginalVMMaintenanceAdmission(context.Background(), h, approval, cost.RunningJSON(), cost.RetainedJSON(), clock, 5*time.Minute, reads(&calls))
	var report struct {
		Schema, ApprovalSHA256, ReviewSHA256, SourceSHA256, RecoverySHA256                         string
		ApprovedResourceObservationSHA256, CurrentResourceObservationSHA256, ServiceEvidenceSHA256 string
		CostComparison, CurrentResourceObservation                                                 json.RawMessage
		ValidUntil                                                                                 time.Time
	}
	if err != nil || json.Unmarshal(receipt, &report) != nil || report.Schema != "OriginalVMMaintenanceAdmissionV1" ||
		report.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || report.ReviewSHA256 != h.digest ||
		report.SourceSHA256 != b.sourceSHA || report.RecoverySHA256 != b.recovery.digest ||
		report.ApprovedResourceObservationSHA256 != review.ResourceObservationSHA256 ||
		report.CurrentResourceObservationSHA256 != backupHash(report.CurrentResourceObservation) ||
		report.CurrentResourceObservationSHA256 == report.ApprovedResourceObservationSHA256 ||
		report.ServiceEvidenceSHA256 != review.ServiceEvidenceSHA256 || len(report.CostComparison) == 0 ||
		!report.ValidUntil.Equal(until) || !clock().Before(until) || strings.Join(calls, ",") != "cost,recovery,credential,compute,host" {
		t.Fatal("complete fresh read-only admission missing", err, calls)
	}
	for _, fault := range []string{"canceled", "price", "cost ceiling", "recovery", "cancel during recovery", "credential", "compute", "host", "ledger", "stale approval", "unsealed history", "changed history", "source drift", "recovery drift"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			candidateApproval, candidateHistory := approval, h
			candidateClock := clock
			var stages []string
			candidate := reads(&stages)
			switch fault {
			case "unsealed history", "changed history":
				copy := *h
				candidateHistory = &copy
				if fault == "unsealed history" {
					copy.validatedReview = [32]byte{}
				} else {
					copy.review.ServiceEvidenceSHA256 = strings.Repeat("f", 64)
				}
			case "source drift", "recovery drift":
				name := "deployment-host-volume-" + review.ApplyOperationID + ".receipt.json"
				if fault == "recovery drift" {
					name = "deployment-operation-" + review.RecoveryOperationID + ".deployment-terminal-result.json"
				}
				path := filepath.Join(s.directory.Path(), name)
				original, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				t.Cleanup(func() {
					if err := os.WriteFile(path, original, 0600); err != nil {
						t.Error(err)
					}
				})
				if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			case "price":
				candidate.cost = func(context.Context, *originalVMMaintenanceHistory, growthMonthlyWorkload, time.Time) (originalVMMaintenanceCost, error) {
					record(&stages, "cost")
					return originalVMMaintenanceCost{}, errors.New("pricing denied")
				}
			case "cost ceiling":
				candidate.cost = func(context.Context, *originalVMMaintenanceHistory, growthMonthlyWorkload, time.Time) (originalVMMaintenanceCost, error) {
					record(&stages, "cost")
					return syntheticMaintenancePriceChange(t, cost, 100, 10), nil
				}
			case "recovery":
				original := candidate.recovery
				candidate.recovery = func(ctx context.Context, history *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
					v, err := original(ctx, history)
					v.recoverySHA = backupHash([]byte("foreign rehearsal"))
					return v, err
				}
			case "cancel during recovery":
				original := candidate.recovery
				candidate.recovery = func(ctx context.Context, history *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error) {
					v, err := original(ctx, history)
					cancel()
					return v, err
				}
			case "credential":
				candidate.host = func(context.Context) error {
					record(&stages, "credential")
					return errors.New("issuance refused")
				}
			case "compute":
				original := candidate.compute
				candidate.compute = func(ctx context.Context, history *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error) {
					v, err := original(ctx, history)
					v.capacity.attachment.target.Instance.ID = "999"
					return v, err
				}
			case "host":
				original := candidate.quiescence
				candidate.quiescence = func(ctx context.Context, basis *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
					v, err := original(ctx, basis)
					v.document = bytes.Clone(v.document)
					v.document[0] = '!'
					return v, err
				}
			case "ledger":
				changed := review
				changed.ServiceEvidenceSHA256 = backupHash([]byte("foreign backup ledger"))
				changedRaw, marshalErr := json.Marshal(changed)
				changedDigest, digestErr := changed.SHA256()
				if marshalErr != nil || digestErr != nil {
					t.Fatal("ledger fixture")
				}
				candidateApproval, err = control.PrepareVMMaintenanceApproval(changedRaw, changed.OperationID, changed.Account, changedDigest, changed.Environment, changed.CreatedAt)
				candidateHistory, _ = readOriginalVMMaintenanceHistory(s.directory, changedRaw, clock())
				if err != nil || candidateHistory == nil {
					t.Fatal("foreign ledger fixture", err)
				}
				candidate.cost = func(context.Context, *originalVMMaintenanceHistory, growthMonthlyWorkload, time.Time) (originalVMMaintenanceCost, error) {
					record(&stages, "cost")
					return cost, nil
				}
			case "stale approval":
				candidateClock = func() time.Time { return approval.ValidUntil() }
			}
			if fault == "unsealed history" || fault == "changed history" || fault == "source drift" || fault == "recovery drift" {
				client, sdk := testReadClient(t, "valid", 30*time.Second)
				client.clock = candidateClock
				if result, err := client.inspectOriginalVMMaintenanceProviderBoundary(ctx, candidateHistory, candidateApproval, cost.RunningJSON(), cost.RetainedJSON(), false); err == nil || result != (vmmaintenance.ProviderBoundary{}) || len(commandLog(t, sdk)) != 0 {
					t.Fatal("invalid retained history dispatched provider reads", fault)
				}
			}
			if raw, _, err := observeOriginalVMMaintenanceAdmission(ctx, candidateHistory, candidateApproval, cost.RunningJSON(), cost.RetainedJSON(), candidateClock, 5*time.Minute, candidate); err == nil || raw != nil {
				t.Fatal("unsafe preflight admitted", fault)
			}
			if (fault == "canceled" || fault == "stale approval") && len(stages) != 0 {
				t.Fatal("invalid admission dispatched reads", fault, stages)
			}
			if fault == "cancel during recovery" && strings.Join(stages, ",") != "cost,recovery" {
				t.Fatal("canceled admission continued provider or host reads", stages)
			}
			if fault == "credential" && strings.Join(stages, ",") != "cost,recovery,credential" {
				t.Fatal("refused credential issue continued to compute or host reads", stages)
			}
			// The provider boundary issues no credential and reads no host.
			if fault != "host" && fault != "ledger" && fault != "credential" {
				ctx, cancel = context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				stages = nil
				if result, err := observeOriginalVMMaintenanceProviderBoundary(ctx, candidateHistory, candidateApproval, cost.RunningJSON(), cost.RetainedJSON(), candidateClock, 5*time.Minute, false, candidate); err == nil || result != (vmmaintenance.ProviderBoundary{}) {
					t.Fatal("unsafe provider boundary admitted", fault)
				}
				if (fault == "canceled" || fault == "stale approval") && len(stages) != 0 {
					t.Fatal("invalid provider boundary dispatched reads", fault, stages)
				}
				// Cost and recovery run at once; a cancellation during them
				// stops the boundary before the VM read.
				if fault == "cancel during recovery" && strings.Join(slices.Sorted(slices.Values(stages)), ",") != "cost,recovery" {
					t.Fatal("canceled provider boundary continued to compute", stages)
				}
			}
		})
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if result, err := c.InspectOriginalVMMaintenanceProviderBoundary(context.Background(), OriginalVMMaintenanceProviderBoundaryOptions{Directory: s.directory}); err == nil || result != (vmmaintenance.ProviderBoundary{}) || len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid provider boundary approval dispatched SDK reads")
	}
	if raw, err := c.InspectOriginalVMMaintenanceAdmission(context.Background(), OriginalVMMaintenanceAdmissionOptions{Directory: s.directory}); err == nil || raw != nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid approval dispatched SDK reads")
	}
	if raw, err := c.InspectOriginalVMMaintenanceAdmission(context.Background(), OriginalVMMaintenanceAdmissionOptions{Directory: s.directory, Approval: approval,
		RunningForecastJSON: cost.RunningJSON(), RetainedForecastJSON: cost.RetainedJSON()}); err == nil || raw != nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("missing host credential dispatched SDK reads")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := b.boot.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: "999", Instance: s.host.Instance.Name,
		Zone: s.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	access := hosttransport.Request{SessionKeySHA256: b.boot.grant.SessionKeySHA256(), User: "operator", Stack: s.inputs.StackDirectory,
		ReleaseSHA256: s.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer,
		ExpiresAt: time.Now().UTC().Add(50 * time.Second).Truncate(time.Second), ControlRead: &target}
	if raw, err := c.InspectOriginalVMMaintenanceAdmission(context.Background(), OriginalVMMaintenanceAdmissionOptions{Directory: s.directory,
		Approval: approval, RunningForecastJSON: cost.RunningJSON(), RetainedForecastJSON: cost.RetainedJSON(), HostAccess: issuedMaintenanceHostCredential(access).hostAccess}); err == nil || raw != nil {
		// The credential is checked when the admission takes it, after the
		// cost and recovery reads (it may be issued only then), so provider
		// reads may precede this refusal; no host read can follow it.
		t.Fatal("foreign numeric host admitted")
	}
}
