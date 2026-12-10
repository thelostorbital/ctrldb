// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// failedCloseReleaseCheck admits only the reviewed close: the release of the
// failed apply's own held record at the expected generation.
func failedCloseReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	if slices.Contains(s.Events, "failed-close-release") {
		t.Fatal("repeated failed apply close")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.OperationID != s.FailedClose.Operation {
		t.Fatal("close released something other than the failed apply's held lock")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign close release")
	}
}

const failedApplyLockGeneration = 900

// failApplyFixture turns the growth fixture's completed apply into one that
// failed after the VM insert: no terminal records, no application firewall,
// DR job or monitoring results, an application-firewall intent without a
// result (an uncertain write) and the apply's own held lock, its lease long
// expired, with the apply's verified record of writing it.
func failApplyFixture(t *testing.T, s *diskGrowthSource, path string) control.LockRecordV2 {
	t.Helper()
	op := s.approval.Scope().OperationID
	gate := "deployment-storage-admission-" + op
	writeTeardownApplyRecords(t, s)
	for _, name := range []string{gate + ".deployment-terminal-result.json", gate + ".deployment-terminal-intent.json", gate + ".application-firewall-verified.json", gate + ".dr-transfer-job-result.json", gate + ".monitoring-descriptor-01-result.json", gate + ".monitoring-policy-backup_missed-result.json", gate + ".monitoring-policy-mongodb_down-result.json", gate + ".monitoring-channel-01-result.json"} {
		if err := os.Remove(filepath.Join(s.directory.Path(), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	growthSourceWrite(t, s.directory, gate+".application-firewall-intent.json", map[string]any{"Schema": "DeploymentApplicationFirewallIntentV1"})
	at := approvedAt(s.approval).Add(time.Second)
	held := approvedStoreRecord(t, s.approval, at)
	_, raw, err := control.SealLockRecordV2(held)
	if err != nil {
		t.Fatal(err)
	}
	state, err := readStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	bucket, name := state.Lock["bucket"].(string), state.Lock["name"].(string)
	d := control.DescribeContent(raw)
	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], d.CRC32C)
	created := at.Add(time.Second)
	state.Lock = map[string]any{"bucket": bucket, "name": name, "generation": strconv.Itoa(failedApplyLockGeneration), "metageneration": "1", "size": strconv.Itoa(len(raw)), "crc32c": base64.StdEncoding.EncodeToString(sum[:]), "timeCreated": created.Format(time.RFC3339Nano), "contentType": "application/json"}
	scriptResponse(t, state.SDK, "storage_cat_"+strings.ReplaceAll(objectURL(bucket, name)+"#"+strconv.Itoa(failedApplyLockGeneration), "/", "_"), string(raw), 0)
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	target := sdkDeploymentLockInsertTarget{Account: s.inputs.Account, Project: s.inputs.Project, Bucket: bucket, Object: name, ExpectedGeneration: 456, Content: raw}
	prefix := "deployment-lock-" + strings.Repeat("e", 64)
	growthSourceWrite(t, s.directory, prefix+".intent.json", struct {
		Schema                 string
		Target                 sdkDeploymentLockInsertTarget
		IntendedAt, ValidUntil time.Time
	}{"DeploymentLockWriteIntentV1", target, at, at.Add(time.Minute)})
	growthSourceWrite(t, s.directory, prefix+".verification.json", struct {
		Schema      string
		Observation map[string]any
		Descriptor  control.ProviderObjectDescriptorV1
		ValidUntil  time.Time
	}{"DeploymentLockStoreVerificationV1", map[string]any{"Schema": "DeploymentLockObservationV1"}, control.ProviderObjectDescriptorV1{Generation: failedApplyLockGeneration, Size: d.Size, CRC32C: d.CRC32C, TimeCreated: created}, at.Add(time.Minute)})
	return held
}

// An apply fails after the VM insert with one uncertain write. The reviewed
// close releases its expired lock and records what it created; teardown then
// deletes every verified resource, retains the uncertain one and releases.
// Refusals: non-disposable manifest, a lease that may still be live, changed
// records and replay, each without any provider change.
func TestFailedDisposableApplyCloseThenTeardownThroughSDK(t *testing.T) {
	runFailedApplyCloseSDK(t)
}

func runFailedApplyCloseSDK(t *testing.T) {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	c, path := growthControllerStorageSDK(t, f)
	c.clock = time.Now
	c.evidenceTTL = observation.MaxEvidenceLifetime
	s := f.basis.source
	apply := s.approval.Scope().OperationID
	held := failApplyFixture(t, s, path)
	state, err := readStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	state.RealClock = true
	state.FailedClose = &teardownSDKFixture{Operation: apply}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	unchanged := func(stage string) {
		t.Helper()
		after, err := readStorageFactoryState(path)
		if err != nil || after.Lock["generation"] != strconv.Itoa(failedApplyLockGeneration) || slices.ContainsFunc(after.Events, func(e string) bool { return e != "renew" }) {
			t.Fatal(stage, "changed the provider")
		}
	}

	// The growth fixture's apply is a staging manifest: the public review
	// and close refuse it before any provider call.
	operation := "op-5555555555555555"
	if _, _, err := c.ReviewFailedDisposableApply(context.Background(), FailedApplyCloseReviewOptions{Directory: s.directory, ApplyOperationID: apply, OperationID: operation}); !errors.Is(err, errFailedApplyClose) || !strings.Contains(err.Error(), "manifest class is not disposable") {
		t.Fatal("non-disposable apply reviewed", err)
	}
	// Past the class gate, the records establish the review.
	source, err := readFailedApplyRecords(s.directory, s.approval)
	if err != nil {
		t.Fatal("failed apply records", err)
	}
	if !slices.Equal(source.uncertain, []string{"application-firewall"}) || source.lock.Generation != failedApplyLockGeneration || source.lock.SHA256 != held.RecordSHA256 {
		t.Fatal("unexpected uncertain writes or lock", source.uncertain, source.lock)
	}
	for _, r := range source.resources {
		if slices.Contains([]string{"compute-firewall-application", "transfer-job", "alert-policy", "alert-channel", "metric-descriptor"}, r.Kind) {
			t.Fatal("unverified resource listed for deletion", r.Step)
		}
	}
	if !slices.ContainsFunc(source.resources, func(r provision.TeardownResource) bool { return r.Kind == "compute-instance" }) {
		t.Fatal("verified VM missing from the review")
	}
	// A lease that may still be live (its end plus the margin is ahead) refuses.
	live := source
	live.lock.ClosableAt = time.Now().UTC().Add(time.Minute)
	if _, _, err := buildFailedApplyCloseReview(live, operation, time.Now().UTC()); !errors.Is(err, errFailedApplyClose) || !strings.Contains(err.Error(), "may still be running") {
		t.Fatal("live lease reviewed", err)
	}
	encoded, review, err := buildFailedApplyCloseReview(source, operation, c.clock().UTC())
	if err != nil {
		t.Fatal("review", err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareFailedApplyCloseApproval(encoded, operation, review.Account, digest, review.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("approval", err)
	}
	options := FailedApplyCloseOptions{Approval: approval, Directory: s.directory, Version: "v0.0.0-test"}
	if _, err := c.CloseFailedDisposableApply(context.Background(), options); !errors.Is(err, errFailedApplyClose) || !strings.Contains(err.Error(), "manifest class is not disposable") {
		t.Fatal("non-disposable apply closed", err)
	}
	unchanged("class refusal")
	// A changed record after the review refuses before any provider call.
	network := filepath.Join(s.directory.Path(), "deployment-network-"+apply+"-network.verified.json")
	original, err := os.ReadFile(network)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(network, bytes.ReplaceAll(original, []byte(`"3001"`), []byte(`"3999"`)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.closeFailedApply(context.Background(), options); !errors.Is(err, errFailedApplyClose) {
		t.Fatal("tampered records closed", err)
	}
	unchanged("tampered records")
	if err := os.WriteFile(network, original, 0600); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	closure, err := c.closeFailedApply(context.Background(), options)
	t.Log("close elapsed:", time.Since(started))
	if err != nil {
		t.Fatal("close", err)
	}
	state, err = readStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	events := slices.DeleteFunc(slices.Clone(state.Events), func(e string) bool { return e == "renew" })
	if !slices.Equal(events, []string{"failed-close-release"}) || closure.ReleasedSHA256 == "" || !slices.Equal(closure.Uncertain, source.uncertain) || len(closure.Resources) != len(source.resources) {
		t.Fatal("close did not release exactly once", events)
	}
	if _, err := readFailedApplyClosure(s.directory, apply); err != nil {
		t.Fatal("closure record", err)
	}
	// Live attempt 114: the release reached the provider but its readback
	// failed, so the close recorded only an uncertain outcome. A new reviewed
	// close adopts exactly that release without writing the lock again.
	stateDir := s.directory.Path()
	for _, name := range []string{"deployment-operation-" + operation + ".failed-apply-close-result.json", "deployment-storage-admission-" + apply + ".deployment-terminal-closed.json"} {
		if err := os.Remove(filepath.Join(stateDir, name)); err != nil {
			t.Fatal("simulate lost confirmation", err)
		}
	}
	if err := os.WriteFile(filepath.Join(stateDir, "deployment-operation-"+operation+".failed-apply-close-uncertain.json"), []byte(`{"Schema":"FailedApplyCloseUncertainV1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	adopting := "op-7777777777777777"
	adoptEncoded, adoptReview, err := buildFailedApplyCloseReview(source, adopting, c.clock().UTC())
	if err != nil {
		t.Fatal("adopting review", err)
	}
	adoptDigest, err := adoptReview.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	adoptApproval, err := control.PrepareFailedApplyCloseApproval(adoptEncoded, adopting, adoptReview.Account, adoptDigest, adoptReview.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("adopting approval", err)
	}
	adoptOptions := FailedApplyCloseOptions{Approval: adoptApproval, Directory: s.directory, Version: "v0.0.0-test"}
	// A different CLI version would have written a different released record.
	// Each close is its own operation (its storage review record is written
	// once), so the refused close uses a separate reviewed operation.
	foreign := "op-8888888888888888"
	foreignEncoded, foreignReview, err := buildFailedApplyCloseReview(source, foreign, c.clock().UTC())
	if err != nil {
		t.Fatal("foreign review", err)
	}
	foreignDigest, err := foreignReview.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	foreignApproval, err := control.PrepareFailedApplyCloseApproval(foreignEncoded, foreign, foreignReview.Account, foreignDigest, foreignReview.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("foreign approval", err)
	}
	if _, err := c.closeFailedApply(context.Background(), FailedApplyCloseOptions{Approval: foreignApproval, Directory: s.directory, Version: "v0.0.1-other"}); !errors.Is(err, errFailedApplyClose) || !strings.Contains(err.Error(), "changed since the review") {
		t.Fatal("foreign release adopted", err)
	}
	adopted, err := c.closeFailedApply(context.Background(), adoptOptions)
	if err != nil {
		t.Fatal("adopting close", err)
	}
	if adopted.ReleasedSHA256 != closure.ReleasedSHA256 || adopted.CloseOperationID != adopting {
		t.Fatal("adopted a different release", adopted.ReleasedSHA256, closure.ReleasedSHA256)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "deployment-operation-"+adopting+".failed-apply-close-adopted.json")); err != nil {
		t.Fatal("adoption not recorded", err)
	}
	if adoptedState, err := readStorageFactoryState(path); err != nil || len(adoptedState.Events) != len(state.Events) {
		t.Fatal("adopting close wrote the provider again")
	}
	if _, err := readFailedApplyClosure(s.directory, apply); err != nil {
		t.Fatal("adopted closure record", err)
	}
	// Replay refuses: the apply is closed and its lock released.
	if _, err := c.closeFailedApply(context.Background(), options); !errors.Is(err, errFailedApplyClose) || !strings.Contains(err.Error(), "already closed") {
		t.Fatal("close replay accepted", err)
	}
	after, err := readStorageFactoryState(path)
	if err != nil || len(after.Events) != len(state.Events) {
		t.Fatal("close replay changed the provider")
	}

	// Teardown of the closed apply deletes every verified resource and
	// retains the uncertain write.
	teardownOperation := "op-6666666666666666"
	teardownEncoded, teardownReview := teardownSDKReview(t, c, s, teardownOperation)
	if !slices.ContainsFunc(teardownReview.Retained, func(r provision.TeardownRetained) bool { return r.Name == "uncertain write application-firewall" }) || len(teardownReview.Resources) != len(source.resources) {
		t.Fatal("teardown review of the closed apply", teardownReview.Retained)
	}
	provider := newTeardownSDKProvider(t, c.googleIdentity.base, path, s.inputs.Account, s.inputs.Project, teardownReview.Resources)
	c.googleIdentity.base = provider
	after.FailedClose = nil
	after.Teardown = &teardownSDKFixture{Operation: teardownOperation, Deletions: len(teardownReview.Resources)}
	if err := os.WriteFile(path, growthSourceJSON(t, after), 0600); err != nil {
		t.Fatal(err)
	}
	teardownDigest, err := teardownReview.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	teardownApproval, err := control.PrepareTeardownApproval(teardownEncoded, teardownOperation, teardownReview.Account, teardownDigest, teardownReview.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("teardown approval", err)
	}
	holder := control.BootstrapHolderV1{Account: teardownApproval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	started = time.Now()
	result, err := c.TeardownDisposableDeployment(context.Background(), DeploymentTeardownOptions{Approval: teardownApproval, Directory: s.directory, Holder: holder, Version: "v0.0.0-test", Progress: func(stage string) { t.Log(time.Since(started).Round(100*time.Millisecond), stage) }})
	t.Log("teardown elapsed:", time.Since(started))
	if err != nil {
		t.Fatal("teardown of the closed apply", err)
	}
	if !result.Released || len(result.Outcomes) != len(teardownReview.Resources) {
		t.Fatal("teardown did not complete", len(result.Outcomes))
	}
	final, err := readStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	if final.Events[len(final.Events)-1] != "teardown-release" {
		t.Fatal("teardown release not last", final.Events)
	}
}

// Live attempt 107 (9 Dec 2026): the apply's last renewal reached the provider
// and its submission was recorded, but the apply stopped before readback
// verification. The review must name that accepted generation; the close
// re-reads the lock and releases only that exact record.
func TestFailedApplyLockIncludesAcceptedUnverifiedRenewal(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	_, path := growthControllerStorageSDK(t, f)
	s := f.basis.source
	held := failApplyFixture(t, s, path)
	renewed := held
	client := *held.Client
	client.HeartbeatSequence++
	renewed.Client = &client
	beat, lease := held.HeartbeatAt.Add(30*time.Second), held.LeaseUntil.Add(30*time.Second)
	renewed.HeartbeatAt, renewed.LeaseUntil = &beat, &lease
	renewed, raw, err := control.SealLockRecordV2(renewed)
	if err != nil {
		t.Fatal(err)
	}
	state, err := readStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	target := sdkDeploymentLockInsertTarget{Account: s.inputs.Account, Project: s.inputs.Project, Bucket: state.Lock["bucket"].(string), Object: state.Lock["name"].(string), ExpectedGeneration: failedApplyLockGeneration, Content: raw}
	if !target.valid() {
		t.Fatal("renewal fixture target invalid")
	}
	prefix := "deployment-lock-" + strings.Repeat("f", 64)
	intent := growthSourceWrite(t, s.directory, prefix+".intent.json", struct {
		Schema                 string
		Target                 sdkDeploymentLockInsertTarget
		IntendedAt, ValidUntil time.Time
	}{"DeploymentLockWriteIntentV1", target, beat, beat.Add(time.Minute)})
	read := func() (provision.FailedApplyLock, error) {
		source, err := readFailedApplyRecords(s.directory, s.approval)
		return source.lock, err
	}
	// An intent without an accepted response leaves the verified record.
	if lock, err := read(); err != nil || lock.Generation != failedApplyLockGeneration || lock.SHA256 != held.RecordSHA256 {
		t.Fatal("unaccepted renewal changed the reviewed lock", lock, err)
	}
	digest := sha256.Sum256(intent)
	submission := func(hash string) {
		growthSourceWrite(t, s.directory, prefix+".submission.json", struct {
			Schema, IntentSHA256, ResponseSHA256, AdmissionSHA256 string
			Descriptor                                            control.ObjectDescriptor
		}{"DeploymentLockSubmissionV1", hash, strings.Repeat("0", 64), "", control.ObjectDescriptor{Generation: failedApplyLockGeneration + 1, Size: int64(len(raw))}})
	}
	submission(hex.EncodeToString(digest[:]))
	lock, err := read()
	if err != nil || lock.Generation != failedApplyLockGeneration+1 || lock.SHA256 != renewed.RecordSHA256 || !lock.LeaseUntil.Equal(lease) || !lock.ClosableAt.Equal(lease.Add(provision.FailedApplyCloseMargin)) {
		t.Fatal("accepted renewal not reviewed", lock, err)
	}
	// A submission bound to other intent bytes refuses the review.
	submission(strings.Repeat("a", 64))
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "malformed lock write submission") {
		t.Fatal("foreign submission accepted", err)
	}
}
