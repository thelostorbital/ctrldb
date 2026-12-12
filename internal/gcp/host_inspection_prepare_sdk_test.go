// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

func inspectionControllerReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	if !slices.Contains(s.Events, "growth-certificate") || slices.Contains(s.Events, "inspection-release") {
		t.Fatal("premature/repeated inspection release")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.WorkflowID != domain.HostInspectionWorkflowID {
		t.Fatal("inspection release without held owner")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign inspection release")
	}
	completed, err := os.ReadFile(filepath.Join(s.InspectionDirectory, "deployment-host-inspection-"+held.OperationID+"-review.completed.json"))
	var header struct{ Schema string }
	if err != nil || json.Unmarshal(completed, &header) != nil {
		t.Fatal("missing inspection completion", err)
	}
	switch header.Schema {
	case "ApplicationRotationInspectionCompletedV1":
		checkApplicationRotationInspectionRelease(t, s, held, completed)
	case "HostInspectionPreparationCompletedV1":
		var document preparedVMReviewDocument
		// A prepared review may release after its one-minute evidence
		// (document.ValidUntil) expires, within its five-minute credential
		// (owner decision 2026-12-05).
		now := s.now()
		if !canonicalGrowthRecord(completed, &document) || document.InspectionOperationID != held.OperationID || document.InspectionApprovalSHA256 != held.EnvelopeSHA256 || now.Before(document.CompletedAt) || !now.Before(document.CompletedAt.Add(5*time.Minute)) {
			t.Fatal("release outside the prepared review's credential window", err)
		}
		review, err := provision.ParseVMMaintenanceReview(document.Review)
		if err != nil || review.OperationID == held.OperationID || review.ServiceEvidenceSHA256 == originalMaintenancePreviewHash {
			t.Fatal("release with unobserved VM review", err)
		}
	default:
		t.Fatal("unknown inspection completion")
	}
	intentRaw, err := os.ReadFile(filepath.Join(s.InspectionDirectory, "deployment-operation-"+held.OperationID+".deployment-terminal-intent.json"))
	var intent struct{ Schema, OperationID, OutcomesSHA256 string }
	if err != nil || json.Unmarshal(intentRaw, &intent) != nil || intent.Schema != "DeploymentTerminalIntentV1" || intent.OperationID != held.OperationID || intent.OutcomesSHA256 != backupHash(completed) {
		t.Fatal("release without exact inspection terminal intent", err)
	}
}

func TestHostInspectionPreparationThroughSDK(t *testing.T) {
	for index, fault := range []string{"none", "no completed backup", "growth-certificate-uncertain", "inspection-release-uncertain", "premature release"} {
		t.Run(fault, func(t *testing.T) {
			// Each synthetic cloud starts from the original release. Give it its own
			// local acquisition history rather than rewinding a used deployment.
			t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
			b, original, now := originalMaintenanceFixture(t)
			runHostInspectionPreparationSDK(t, b, original, now, index, fault)
		})
	}
}

func runHostInspectionPreparationSDK(t *testing.T, b *diskGrowthBasis, original provision.VMMaintenanceReview, now time.Time, index int, fault string) {
	t.Helper()
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, original), now)
	if err != nil {
		t.Fatal(err)
	}
	f := growthReviewFixtureInputs{basis: b, now: now, month: original.Cost.Month}
	c, path := growthControllerStorageSDK(t, f)
	c.clock = func() time.Time { return time.Now().UTC() }
	c.evidenceTTL = 5 * time.Minute
	if liveEmulationLatencyNanos.Load() > 0 {
		// Live timings use the live CLI's evidence lifetime.
		c.evidenceTTL = observation.MaxEvidenceLifetime
	}
	workload := growthControllerCostSDK(t, f, path)
	growthControllerProtectionSDK(t, f, path)
	growthControllerCapacitySDK(t, f, path)
	host := growthControllerCredentialSDK(t, f, path)
	installMaintenancePowerSDK(t, path, instancePowerExpectation{b.source.host, b.source.boot, b.source.data, original.MachineType})
	installMaintenancePreviewRecoverySDK(t, f, h, path)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state storageFactorySDKState
	if json.Unmarshal(raw, &state) != nil {
		t.Fatal("state")
	}
	state.RealClock = true
	state.InspectionDirectory = b.source.directory.Path()
	state.Fault = fault
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	operation := fmt.Sprintf("op-%016x", index+1200)
	proposal, err := c.ReviewOriginalHostInspectionAccess(context.Background(), OriginalHostInspectionAccessReviewOptions{Directory: b.source.directory, Account: original.Account, Project: original.Project, ApplyOperationID: original.ApplyOperationID, OperationID: operation})
	if err != nil {
		t.Fatal("inspection proposal", err)
	}
	approval, err := proposal.PrepareApproval(operation, original.Account, backupHash(proposal.JSON()), original.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: original.Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "inspection.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	if fault == "premature release" {
		c.reuseIdentities()
		storage, err := openReleasedDeploymentStorage(c, approval, b.source.directory)
		if err != nil {
			t.Fatal(err)
		}
		owned, err := acquireReleasedDeploymentOwnership(context.Background(), storage, holder, "v0.0.0-test")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = owned.manager.Stop(context.Background()) }()
		if err := storage.journal.write("deployment-terminal-intent", struct {
			Schema, OperationID, OutcomesSHA256 string
			RecordedAt                          time.Time
		}{"DeploymentTerminalIntentV1", operation, strings.Repeat("a", 64), c.clock().UTC()}); err != nil {
			t.Fatal(err)
		}
		if _, err := owned.manager.Release(context.Background()); err == nil {
			t.Fatal("bare intent released inspection owner")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(raw, &state) != nil || slices.Contains(state.Events, "inspection-release") {
			t.Fatal("unverified release reached provider")
		}
		return
	}
	var done chan error
	if fault != "growth-certificate-uncertain" {
		ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(state.GrowthCredential.CA))
		if err != nil {
			t.Fatal(err)
		}
		checker := &ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool { return bytes.Equal(key.Marshal(), ca.PublicKey().Marshal()) }}
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "operator_example_invalid" {
				return nil, errors.New("wrong OS Login user")
			}
			if _, ok := key.(*ssh.Certificate); !ok {
				return nil, errors.New("inspection did not use issued certificate")
			}
			return checker.Authenticate(meta, key)
		}}
		cfg.AddHostKey(host)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"), growthSourceJSON(t, hostInstallIAPFixture{listener.Addr().String(), b.source.host.Instance.Name}), 0600); err != nil {
			t.Fatal(err)
		}
		done = make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				completed := 1
				if fault == "no completed backup" {
					completed = 0
				}
				err = serveMaintenancePreviewSDKHost(conn, cfg, b, completed)
			}
			done <- err
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			select {
			case err := <-done:
				if err != nil && (!errors.Is(err, net.ErrClosed) || !t.Failed()) {
					t.Error("inspection peer", err)
				}
			case <-time.After(time.Second):
				t.Error("inspection peer stalled")
			}
		})
	}
	input := growthSourceJSON(t, vmMaintenanceWorkloadInput{"OriginalVMMaintenanceWorkloadInputV1", original.Account, original.Project, original.ApplyOperationID, f.month, workload})
	options := OriginalVMMaintenancePreparationOptions{Directory: b.source.directory, InspectionApproval: approval, RecoveryOperationID: original.RecoveryOperationID, OperationID: fmt.Sprintf("op-%016x", index+1300), Action: "restart", WorkloadJSON: input, Holder: holder, Version: "v0.0.0-test"}
	result, runErr := c.PrepareOriginalVMMaintenanceReview(context.Background(), options)
	if fault == "none" {
		if runErr != nil || !result.Released || result.InspectionOperationID != operation {
			t.Fatal("prepared lifecycle", runErr)
		}
		review, err := provision.ParseVMMaintenanceReview(result.Preview.JSON())
		if err != nil || review.OperationID != options.OperationID || review.Action != "restart" {
			t.Fatal("prepared review", err)
		}
		// Approve the saved review as the CLI does (provisioning_vm_review.go):
		// consent does not need the review's one-minute evidence to still be
		// fresh; execution re-reads everything (owner decision 2026-12-05).
		digest, err := review.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := control.PrepareVMMaintenanceApproval(result.Preview.JSON(), options.OperationID, original.Account, digest, original.Environment, c.clock().UTC()); err != nil {
			t.Fatal("actual review could not be approved", err)
		}
	} else if runErr == nil || result.Released {
		t.Fatal("failed inspection reported released")
	}
	if fault == "inspection-release-uncertain" && len(result.Preview.JSON()) == 0 {
		t.Fatal("uncertain release lost completed review")
	}
	if (fault == "growth-certificate-uncertain" || fault == "no completed backup") && len(result.Preview.JSON()) != 0 {
		t.Fatal("failed inspection returned a review")
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &state) != nil {
		t.Fatal("final state")
	}
	certificates, releases := 0, 0
	for _, event := range state.Events {
		switch event {
		case "growth-certificate":
			certificates++
		case "inspection-release":
			releases++
		case "renew":
		default:
			t.Fatal("unexpected provider mutation", event)
		}
	}
	wantReleases := 0
	if fault == "none" || fault == "inspection-release-uncertain" {
		wantReleases = 1
	}
	if certificates != 1 || releases != wantReleases {
		t.Fatal("effect counts", certificates, releases)
	}
	if _, err := c.PrepareOriginalVMMaintenanceReview(context.Background(), options); err == nil {
		t.Fatal("same operation retried")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("retry changed provider", err)
	}
}
