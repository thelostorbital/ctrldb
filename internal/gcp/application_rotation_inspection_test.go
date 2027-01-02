// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

func checkApplicationRotationInspectionRelease(t *testing.T, s *storageFactorySDKState, held control.LockRecordV2, raw []byte) {
	t.Helper()
	var document preparedApplicationRotationReviewDocument
	if !canonicalGrowthRecord(raw, &document) || document.InspectionOperationID != held.OperationID || document.InspectionApprovalSHA256 != held.EnvelopeSHA256 || s.now().Before(document.CompletedAt) || !document.CompletedAt.Before(document.ValidUntil) {
		t.Fatal("rotation release lacks fresh completion")
	}
	review, err := hostoperation.ParseApplicationRotationReview(document.Review, s.now())
	if err != nil || review.Schema != "ApplicationRotationReviewV2" || review.OperationID == held.OperationID {
		t.Fatal("unverified rotation review", err)
	}
	var evidence applicationRotationPreviewEvidence
	if !canonicalGrowthRecord(document.Evidence, &evidence) || evidence.ReviewSHA256 != backupHash(document.Review) || !document.CompletedAt.Before(evidence.ValidUntil) {
		t.Fatal("rotation release lacks evidence")
	}
	credential, err := os.ReadFile(filepath.Join(s.InspectionDirectory, "deployment-host-inspection-"+held.OperationID+"-credential.ready.json"))
	if err != nil || backupHash(credential) != document.CredentialReadySHA256 {
		t.Fatal("rotation release lacks credential custody", err)
	}
}

func TestApplicationRotationInspectionPreparationThroughSDK(t *testing.T) {
	for _, fault := range []string{"none", "growth-certificate-uncertain", "review-error", "inspection-release-uncertain", "premature-release", "completion-collision", "slow-release", "release-after-credential"} {
		t.Run(fault, func(t *testing.T) { runApplicationRotationInspectionSDK(t, fault) })
	}
}

// A rotation review (lock, administrator certificate, protection, secret access
// and users, durable review, verified release) at live provider speeds.
func TestApplicationRotationInspectionWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runApplicationRotationInspectionSDK(t, "none")
}

func runApplicationRotationInspectionSDK(t *testing.T, fault string) {
	t.Helper()
	h, options, _ := rotationPreviewFixture(t)
	f := growthReviewFixtureInputs{basis: &diskGrowthBasis{source: h.source}, now: time.Now().UTC()}
	c, path := growthControllerStorageSDK(t, f)
	c.clock = func() time.Time { return time.Now().UTC() }
	c.evidenceTTL = time.Minute
	if liveEmulationLatencyNanos.Load() > 0 {
		// Live timings use the live CLI's evidence lifetime.
		c.evidenceTTL = observation.MaxEvidenceLifetime
	}
	// The review is written while the host's observation is fresh. At live speed
	// the release afterwards outlasts that observation; only the approval and
	// the inspection credential bound it.
	late := fault == "slow-release" || fault == "release-after-credential"
	observed := 30 * time.Second
	if late {
		completed := filepath.Join(options.Directory.Path(), "deployment-host-inspection-op-eeeeeeeeeeeeeeee-review.completed.json")
		var expire sync.Once
		if fault == "slow-release" {
			observed = 10 * time.Second
		}
		c.clock = func() time.Time {
			if _, err := os.Stat(completed); err != nil {
				return time.Now().UTC()
			}
			if fault == "release-after-credential" {
				return time.Now().UTC().Add(6 * time.Minute)
			}
			// Really wait: a clock that jumps loses the lock's continuity.
			expire.Do(func() { time.Sleep(observed) })
			return time.Now().UTC()
		}
	}
	growthControllerCapacitySDK(t, f, path)
	hostKey := growthControllerCredentialSDK(t, f, path)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state storageFactorySDKState
	if json.Unmarshal(raw, &state) != nil {
		t.Fatal("state")
	}
	state.RealClock = true
	state.InspectionDirectory = options.Directory.Path()
	state.Fault = fault
	if late {
		state.Fault = "none"
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	operation := "op-eeeeeeeeeeeeeeee"
	proposal, err := c.ReviewOriginalApplicationRotationInspectionAccess(context.Background(), OriginalHostInspectionAccessReviewOptions{Directory: options.Directory, Account: options.Account, Project: options.Project, ApplyOperationID: options.ApplyOperationID, OperationID: operation})
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := provision.ParseHostInspectionReview(proposal.JSON())
	if err != nil {
		t.Fatal(err)
	}
	a, err := proposal.PrepareApproval(operation, options.Account, backupHash(proposal.JSON()), inspection.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: options.Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "inspection.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	if fault == "premature-release" {
		c.reuseIdentities()
		storage, err := openReleasedDeploymentStorage(c, a, options.Directory)
		if err != nil {
			t.Fatal(err)
		}
		owned, err := acquireReleasedDeploymentOwnership(context.Background(), storage, holder, "test")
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
			t.Fatal("bare intent released rotation inspection")
		}
		after, _ := os.ReadFile(path)
		if json.Unmarshal(after, &state) != nil || slices.Contains(state.Events, "inspection-release") {
			t.Fatal("premature release reached provider")
		}
		return
	}
	calls := 0
	read := func(ctx context.Context, o OriginalApplicationRotationPreviewOptions) (OriginalApplicationRotationPreview, error) {
		calls++
		issue := o.HostAccess
		o.HostAccess = func(ctx context.Context) (hosttransport.Request, error) {
			access, err := issue(ctx)
			if err != nil {
				return access, err
			}
			certificate, ok := access.Signer.PublicKey().(*ssh.Certificate)
			if !ok {
				t.Error("inspection lacks issued certificate")
				return access, errors.New("certificate")
			}
			ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(state.GrowthCredential.CA))
			if err != nil {
				return access, err
			}
			checker := ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool { return bytes.Equal(key.Marshal(), ca.PublicKey().Marshal()) }}
			if !checker.IsUserAuthority(certificate.SignatureKey) || checker.CheckCert(access.User, certificate) != nil {
				t.Error("unverified inspection certificate")
				return access, errors.New("certificate")
			}
			if _, err := issue(ctx); err == nil {
				t.Error("second credential issued")
			}
			if fault == "review-error" {
				return access, errors.New("inspection unavailable")
			}
			return access, nil
		}
		original, err := ReadApplicationHistory(o.Directory, o.ApplyOperationID, c.clock().UTC())
		if err != nil {
			t.Fatal(err)
		}
		// Exercise the real review assembler and pinned SSH reader. Only provider
		// observation values are substituted; credential and lock writes use SDK.
		reads := rotationPreviewReads(t, original, hostKey, func(r *hostoperation.ApplicationUsersObservation) { r.ValidUntil = r.ObservedAt.Add(observed) })
		result, err := observeOriginalApplicationRotationPreview(ctx, original, o, c.clock, min(c.evidenceTTL, applicationRotationReviewWindow), reads)
		if fault == "completion-collision" {
			if err := os.WriteFile(filepath.Join(o.Directory.Path(), "deployment-host-inspection-"+operation+"-review.completed.json"), []byte("sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return result, err
	}
	preparation := OriginalApplicationRotationPreparationOptions{Directory: options.Directory, InspectionApproval: a, OperationID: options.OperationID, Profile: options.Profile, Lifecycle: options.Lifecycle, ReviewValidity: options.ReviewValidity, Holder: holder, Version: "test"}
	result, runErr := c.prepareOriginalApplicationRotationReview(context.Background(), preparation, read)
	if fault == "none" || fault == "slow-release" {
		if runErr != nil || !result.Released || result.InspectionOperationID != operation {
			t.Fatal("rotation preparation", runErr)
		}
		review, err := hostoperation.ParseApplicationRotationReview(result.Preview.JSON(), c.clock().UTC())
		if err != nil || review.OperationID != options.OperationID {
			t.Fatal("review", err)
		}
	} else if runErr == nil || result.Released {
		t.Fatal("uncertain inspection succeeded", fault)
	}
	if fault == "release-after-credential" && !errors.Is(runErr, errHostInspectionPrepare) {
		t.Fatal("expired credential refused for another reason", runErr)
	}
	if fault == "inspection-release-uncertain" && len(result.Preview.JSON()) == 0 {
		t.Fatal("uncertain release lost retained review")
	}
	// The credential is issued during the review, after its provider reads.
	expectedCalls := 1
	if calls != expectedCalls {
		t.Fatal("unexpected review dispatch", calls)
	}
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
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
			t.Fatal("unexpected mutation", event)
		}
	}
	expectedReleases := 0
	if fault == "none" || fault == "slow-release" || fault == "inspection-release-uncertain" {
		expectedReleases = 1
	}
	if certificates != 1 || releases != expectedReleases {
		t.Fatal("mutation counts", certificates, releases)
	}
	if _, err := c.prepareOriginalApplicationRotationReview(context.Background(), preparation, read); err == nil {
		t.Fatal("same inspection retried")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) || calls != expectedCalls {
		t.Fatal("retry reached provider or host", err)
	}
	if fault == "completion-collision" {
		saved, _ := os.ReadFile(filepath.Join(options.Directory.Path(), "deployment-host-inspection-"+operation+"-review.completed.json"))
		if string(saved) != "sentinel" {
			t.Fatal("existing completion overwritten")
		}
	}
}

func TestApplicationRotationInspectionRefusesMissingAuthority(t *testing.T) {
	for _, client := range []*ReadClient{nil, {}, {clock: time.Now, boundary: &processBoundary{}}} {
		result, err := client.PrepareOriginalApplicationRotationReview(context.Background(), OriginalApplicationRotationPreparationOptions{})
		if err == nil || result.Released || len(result.Preview.JSON()) != 0 {
			t.Fatal("missing authority accepted")
		}
	}
	for _, completion := range []*applicationRotationInspectionCompletion{nil, {}} {
		if raw, err := completion.result(time.Now().UTC()); err == nil || len(raw) != 0 {
			t.Fatal("unissued completion accepted")
		}
	}
}
