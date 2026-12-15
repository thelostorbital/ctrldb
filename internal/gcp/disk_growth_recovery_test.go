// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func growthRecoveryReview(t *testing.T, source *diskGrowthSource) (control.DeploymentApproval, provision.RestoreReview) {
	t.Helper()
	var wire struct {
		Manifest, BootImage, PublicBootSource, BootMetadata json.RawMessage
		PricingShape                                        observation.MachineType
	}
	if json.Unmarshal(source.plan.JSON(), &wire) != nil {
		t.Fatal("plan fixture")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	op := "op-2222222222222222"
	target, err := provision.DeriveRestoreTarget(cfg, op)
	if err != nil {
		t.Fatal(err)
	}
	c := target.Configuration
	at := source.completion.CompletedAt.Add(time.Minute)
	provider := func(path string) string { return "projects/" + c.Project() + "/" + path }
	seed := observation.Seed{Account: source.inputs.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(), ObservedAt: at, ValidUntil: at.Add(5 * time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions:      []observation.Region{{Name: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + c.Region())}},
		Zones:        []observation.Zone{{Name: c.Zone(), Region: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + c.Zone())}},
		MachineTypes: []observation.MachineType{wire.PricingShape},
		Resources: []observation.Resource{
			{Kind: observation.ResourceNetwork, Name: c.Network(), Project: c.Project(), Location: "global", ProviderID: provider("global/networks/" + c.Network())},
			{Kind: observation.ResourceSubnetwork, Name: c.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + c.Subnet())},
			{Kind: observation.ResourceSubnetwork, Name: cfg.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + cfg.Subnet())},
		}}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	accounts, _ := provision.PrerequisiteServiceAccounts(c)
	for i, account := range accounts {
		seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: c.Project(), Location: "global", ProviderID: "projects/" + c.Project() + "/serviceAccounts/" + account, ImmutableID: fmt.Sprintf("1%020d", i)})
	}
	inventory, err := observation.NewProvisioningInventory(seed, c.Revision())
	if err != nil {
		t.Fatal(err)
	}
	executor, err := source.plan.HostExecutor(approvedAt(source.approval))
	if err != nil {
		t.Fatal(err)
	}
	client, sdk, bootRequest, _ := publicBootSourceClient(t)
	client.clock = func() time.Time { return at }
	boot, err := client.ObservePublicBootSource(context.Background(), bootRequest)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
	scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`, 0)
	metadata, err := client.ObserveBootMetadata(context.Background(), source.inputs.Account, c.Project(), c.Zone())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := provision.CompileRestoreTarget(provision.Request{HostExecutor: &executor, Configuration: c, Inventory: inventory, Account: source.inputs.Account, Now: at, BootImage: boot.Pin().JSON(), PublicBootSource: boot.JSON(), BootMetadata: metadata.JSON()})
	if err != nil {
		t.Fatal(err)
	}
	name := "ctrldb-0123456789abcdef01234567"
	var manifest struct {
		Spec struct {
			PBM struct {
				Bucket string `json:"bucket"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(wire.Manifest, &manifest) != nil {
		t.Fatal("manifest")
	}
	r := provision.RestoreReview{Schema: "RestoreReviewV1", Class: string(cfg.Manifest().Identity().Metadata.Class), Account: source.inputs.Account, Project: c.Project(), ProjectNumber: source.number, Environment: c.Environment(), ApplyOperationID: source.approval.Scope().OperationID, OperationID: op, ApplyApprovalSHA256: source.approval.Scope().EnvelopeSHA256, ApplyApprovedAt: approvedAt(source.approval), ApplyPlan: source.plan.JSON(), Source: provision.RestoreSource{Instance: cfg.Instance(), Member: cfg.Instance() + "." + cfg.Zone() + ".c.example.internal:27017", Bucket: manifest.Spec.PBM.Bucket, BucketGeneration: "123", Prefix: target.Prefix}, Backup: provision.RestoreBackup{Name: name, MetadataObject: target.Prefix + "/" + name + ".pbm.json", MetadataGeneration: "456", LastWriteSeconds: uint32(at.Add(-time.Hour).Unix()), MetadataCreated: at.Add(-time.Minute)}, CopyObjects: 3, CopyBytes: 1000, MaxCopyBytes: 20000, DisableTargetDeletionProtection: true, TargetPlan: plan.JSON(), Cost: json.RawMessage(`{"schema":"synthetic"}`), SubtotalMicros: 1, CreatedAt: at, ValidUntil: at.Add(55 * time.Minute)}
	growthSourceWrite(t, source.directory, "deployment-host-enrollment-"+source.approval.Scope().OperationID+".guest.json", hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: source.inputs.Project, Zone: "projects/" + source.number + "/zones/" + source.inputs.Zone, InstanceID: source.host.Instance.ID, Instance: cfg.Instance(), PrivateAddress: cfg.PrivateAddress(), Hostname: strings.TrimSuffix(r.Source.Member, ":27017")})
	raw := growthSourceJSON(t, r)
	if _, err := provision.ParseRestoreReview(raw); err != nil {
		t.Fatal(err)
	}
	digest, _ := r.SHA256()
	approval, err := control.PrepareRestoreApproval(raw, op, r.Account, digest, r.Environment, at)
	if err != nil {
		t.Fatal(err)
	}
	return approval, r
}

func growthRecoveryEnrollment(t *testing.T, s *diskGrowthSource, a control.DeploymentApproval, review provision.RestoreReview, public []byte) hostoperation.RunnerInput {
	t.Helper()
	target, plan, err := review.Target()
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := plan.HostBootstrap(review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := hostlayout.New(inputs.StackDirectory, inputs.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	rawManifest := target.Configuration.Manifest().JSON()
	if json.Unmarshal(rawManifest, &manifest) != nil {
		t.Fatal("target manifest")
	}
	at := review.CreatedAt.Add(5 * time.Second)
	expiry := at.Add(20 * time.Minute)
	pin := backupHash(public)
	guest := hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: review.Project, Zone: "projects/" + review.ProjectNumber + "/zones/" + inputs.Zone, InstanceID: "8001", Instance: target.Instance, PrivateAddress: target.Configuration.PrivateAddress(), Hostname: target.Instance + "." + inputs.Zone + ".c.example.internal"}
	request := hostoperation.Request{OperationID: review.OperationID, Project: review.Project, Zone: inputs.Zone, InstanceID: guest.InstanceID, FilesystemUUID: "12345678-1234-4567-89ab-123456789abc", BootDevice: target.Instance + "-boot", DataDevice: inputs.DataDevice, ManifestSHA256: target.Configuration.Revision(), PlanSHA256: a.Scope().PlanSHA256, BundleSHA256: inputs.Executor.BundleSHA256, EngineSHA256: engine.SHA256(), ReplicaSet: manifest.Spec.MongoDB.ReplicaSet, MemberDNS: guest.Hostname, Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: expiry, EscrowControllerKeySHA256: pin, PBMControllerKeySHA256: pin}
	runtime, err := hostruntime.SourceDirectory(inputs.StackDirectory)
	if err != nil {
		t.Fatal(err)
	}
	runner := hostoperation.RunnerInput{Schema: "HostRunnerInputV1", Request: request, Manifest: rawManifest, RuntimeDirectory: runtime, Mode: hostoperation.RestoreRehearsalMode}
	runnerRaw := growthSourceJSON(t, runner)
	checked, err := hostoperation.ParseRunnerInput(runnerRaw, at)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "deployment-host-enrollment-" + review.OperationID
	growthSourceWrite(t, s.directory, prefix+".inputs.json", hostoperation.SessionEnrollmentInput{Schema: "HostSessionEnrollmentV1", PublicKey: public, RunnerInput: runnerRaw})
	growthSourceWrite(t, s.directory, prefix+".intent.json", struct {
		Schema, VolumeSHA256, RuntimeSHA256, ControllerKeySHA256 string
		Deadline, SessionExpiresAt                               time.Time
	}{"DeploymentHostEnrollmentIntentV1", strings.Repeat("a", 64), strings.Repeat("b", 64), pin, at.Add(time.Minute), expiry})
	receipt := hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: review.OperationID, SessionKeySHA256: pin, InputSHA256: backupHash(runnerRaw), BundleSHA256: request.BundleSHA256, RecordedAt: at, ExpiresAt: expiry}
	intent := receipt
	intent.Schema = "HostSessionEnrollmentIntentV1"
	v := hosttransport.EnrollmentVerification{Schema: "HostEnrollmentVerificationV1", SessionKeySHA256: pin, InputSHA256: backupHash(runnerRaw), Intent: growthSourceJSON(t, intent), Result: growthSourceJSON(t, receipt)}
	if checked.VerifyEnrollment(v.Intent, v.Result, pin, at) != nil {
		t.Fatal("enrollment fixture")
	}
	verified := growthSourceWrite(t, s.directory, prefix+".verified.json", struct {
		Schema       string
		Guest        hosttransport.GuestIdentity
		Verification hosttransport.EnrollmentVerification
		Ownership    json.RawMessage
	}{"RestoreHostEnrollmentVerifiedV1", guest, v, growthSourceOwner(t, a, at)})
	growthSourceWrite(t, s.directory, prefix+".receipt.json", receipt)
	growthSourceWrite(t, s.directory, prefix+".outcome.json", hosttransport.EnrollmentOutcome{DispatchAttempted: true, Receipt: &receipt})
	growthSourceWrite(t, s.directory, prefix+".readback.json", struct {
		Verification hosttransport.EnrollmentVerification
		Succeeded    bool
	}{v, true})
	growthSourceWrite(t, s.directory, "restore-host-session-"+review.OperationID+".intent.json", struct {
		Schema, EnrollmentSHA256 string
		ExpiresAt                time.Time
	}{"RestoreHostSessionIntentV1", backupHash(verified), expiry})
	return runner
}

func growthRecoveryCommand(t *testing.T, kind, backup string, point uint32, at time.Time) hostmongo.RestoreDispatchReceipt {
	t.Helper()
	oid := bson.NewObjectID()
	raw, name, err := hostmongo.RestoreCommandDocument(oid, at.Unix(), hostmongo.RestoreRequest{Kind: kind, BackupName: backup, OplogSeconds: point})
	if err != nil {
		t.Fatal(err)
	}
	return hostmongo.RestoreDispatchReceipt{Intent: hostmongo.RestoreCommandIntent{Kind: kind, CommandID: oid.Hex(), Name: name, BackupName: backup, OplogSeconds: point, DocumentSHA256: backupHash(raw), Timestamp: at.Unix()}, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
}

func growthRecoveryFixture(t *testing.T) (*diskGrowthSource, string, time.Time) {
	t.Helper()
	dir, original, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, original.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	a, review := growthRecoveryReview(t, source)
	growthRecoveryBucket(t, source, "backup")
	growthSourceWrite(t, dir, "deployment-approval-"+review.OperationID+".json", json.RawMessage(a.JSON()))
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := growthRecoveryEnrollment(t, source, a, review, public)
	target, _, _ := review.Target()
	storage, err := host.RenderProvisionedPBMStorage(target.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	claim := strings.Repeat("c", 64)
	growthRecoveryAdmission(t, source, a, runner, private, claim, review.CreatedAt.Add(6*time.Second))
	backup := hostmongo.BackupSnapshot{Name: review.Backup.Name, LastWrite: hostmongo.Timestamp{Seconds: review.Backup.LastWriteSeconds}, ObservedAt: review.CreatedAt}
	var receipts []hostoperation.RestoreRehearsalReceipt
	verified := map[string][]byte{}
	for i, kind := range []string{"restore-base", "restore-pitr"} {
		at := review.CreatedAt.Add(time.Duration(10+i*10) * time.Second)
		point := uint32(0)
		if i == 1 {
			point = review.Backup.LastWriteSeconds + 60
		}
		request := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: strings.Repeat("d", 64), Project: review.Project, Zone: runner.Request.Zone, InstanceID: runner.Request.InstanceID, ManifestSHA256: runner.Request.ManifestSHA256, ConfigurationSHA256: storage.SHA256(), ExpiresAt: runner.Request.ExpiresAt}
		permit := hostoperation.RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: request, BackupName: review.Backup.Name, SourceMember: review.Source.Member, OplogSeconds: point, ObservedAt: at, ValidUntil: at.Add(25 * time.Second)}
		if i == 0 {
			verified["storage"] = growthRecoveryStorage(t, source, a, private, request, at.Add(-time.Second), verified)
		}
		document := growthSourceJSON(t, permit)
		signature := ed25519.Sign(private, document)
		command := growthRecoveryCommand(t, "restore", review.Backup.Name, point, at)
		newest := time.Unix(int64(review.Backup.LastWriteSeconds)-60, 0).UTC()
		if i == 1 {
			newest = time.Unix(int64(point)-60, 0).UTC()
		}
		r := hostoperation.RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: claim, Kind: kind, Backup: backup, Window: &hostmongo.PITRWindow{Backup: backup, End: hostmongo.Timestamp{Seconds: review.Backup.LastWriteSeconds + 120}}, Restore: command, Progress: hostmongo.RestoreProgress{Name: command.Intent.Name, CommandID: command.Intent.CommandID, Backup: review.Backup.Name, Status: "done", PITR: int64(point), Terminal: true, ObservedAt: at, Found: true}, Canaries: hostmongo.CanaryObservation{Newest: newest.Format(time.RFC3339), NewestAt: newest, Count: 2, ObservedAt: at}, DispatchedAt: at, CompletedAt: at, Verified: true}
		if i == 0 {
			resync := growthRecoveryCommand(t, "resync", "", 0, at)
			r.Resync = &resync
		}
		raw := growthSourceJSON(t, r)
		signed, err := hostoperation.VerifyRestoreRehearsalPermit(public, document, signature, at)
		if err != nil || signed.ValidateRestoreReceipt(raw, true) != nil {
			t.Fatal("receipt fixture", err)
		}
		prefix := "host-admission-" + review.OperationID + ".protection." + kind
		growthSourceWrite(t, dir, prefix+".intent.json", growthRestoreIntent{"DeploymentHostProtectionIntentV1", kind, growthSourceOwner(t, a, at.Add(-time.Millisecond)), growthSourceOwner(t, a, at.Add(-time.Millisecond)), document, signature})
		frame := growthSourceJSON(t, struct {
			Schema    string          `json:"schema"`
			Kind      string          `json:"kind"`
			Receipt   json.RawMessage `json:"receipt"`
			Succeeded bool            `json:"succeeded"`
			Terminal  bool            `json:"terminal"`
		}{"HostControllerProtectionResultV1", kind, raw, true, false})
		growthSourceWrite(t, dir, prefix+".result.json", struct {
			Schema string
			Frame  hostoperation.ControllerFrame
		}{"DeploymentHostProtectionResultV1", hostoperation.ControllerFrame{Kind: "protection-result", Document: frame}})
		growthSourceWrite(t, dir, prefix+".verified.json", struct {
			Schema    string
			Ownership json.RawMessage
		}{"DeploymentHostProtectionVerifiedV1", growthSourceOwner(t, a, at.Add(time.Second))})
		receipts = append(receipts, r)
		verified[kind] = raw
	}
	growthSourceWrite(t, dir, "restore-host-session-"+review.OperationID+".outcome.json", struct {
		Schema   string
		Session  control.RestoreHostSessionResult
		Verified map[string][]byte
	}{"RestoreHostSessionOutcomeV1", control.RestoreHostSessionResult{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, Completed: 3, Restores: receipts}, verified})
	cleanup, err := growthRestoreCleanupShape(review)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cleanup {
		cleanup[i].State = "deleted"
		if cleanup[i].Kind == "compute-instance-protection" {
			cleanup[i].State = "protection-disabled"
		}
		if cleanup[i].Kind == teardownBucketContents {
			cleanup[i].State = "emptied-retained"
		}
	}
	result := RestoreRehearsalResult{Restores: receipts, Cleanup: cleanup}
	end := review.CreatedAt.Add(time.Minute)
	prefix := "deployment-operation-" + review.OperationID
	growthSourceWrite(t, dir, prefix+".deployment-terminal-intent.json", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", review.OperationID, backupHash(growthSourceJSON(t, result)), end})
	growthSourceWrite(t, dir, prefix+".deployment-terminal-result.json", growthRestoreCompletion{"RestoreRehearsalCompletionV1", review.OperationID, "verified", strings.Repeat("e", 64), control.ProviderObjectDescriptorV1{Generation: 900, Size: 100, TimeCreated: end}, result, end})
	return source, review.OperationID, now
}

func TestDiskGrowthRecoveryBindsHistoricalSignedRestore(t *testing.T) {
	source, op, now := growthRecoveryFixture(t)
	evidence, err := readDiskGrowthRecovery(source, op, now)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.digest == "" || !evidence.records.unchanged() || evidence.records.approval.ValidAt(now) {
		t.Fatal("historical evidence renewed authority or lacked binding")
	}
	if _, err := readDiskGrowthRecovery(source, op, evidence.validUntil); err == nil {
		t.Fatal("expired recovery accepted")
	}
	path := filepath.Join(source.directory.Path(), "host-admission-"+op+".protection.restore-pitr.intent.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var intent growthRestoreIntent
	if json.Unmarshal(original, &intent) != nil {
		t.Fatal("intent fixture")
	}
	intent.Signature[0] ^= 1
	growthSourceWrite(t, source.directory, filepath.Base(path), intent)
	if evidence.records.unchanged() {
		t.Fatal("changed evidence remained current")
	}
	if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
		t.Fatal("forged permit accepted")
	}
}

func growthRecoveryAdmission(t *testing.T, s *diskGrowthSource, a control.DeploymentApproval, runner hostoperation.RunnerInput, private ed25519.PrivateKey, claim string, at time.Time) {
	t.Helper()
	checked, err := hostoperation.ParseRunnerInput(growthSourceJSON(t, runner), at)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := checked.Prepare(context.Background(), at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := prepared.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	request, err := prepared.Request()
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := prepared.CertificatePEM()
	if err != nil {
		t.Fatal(err)
	}
	public := hostoperation.PreparedPublicInitialization{Schema: "HostPreparedInitializationV1", Request: request, CertificatePEM: certificate}
	// As live: the admission is observed at the lock heartbeat it wrote, and
	// storage creates that lock object afterwards (attempt 156).
	ownership := growthSourceOwner(t, a, at)
	admission := hostoperation.InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: request, OwnershipSHA256: backupHash(ownership), ObservedAt: at, ValidUntil: at.Add(25 * time.Second)}
	document := growthSourceJSON(t, admission)
	prefix := "host-admission-" + a.Scope().OperationID
	growthSourceWrite(t, s.directory, prefix+".intent.json", growthRestoreAdmissionIntent{"DeploymentHostAdmissionIntentV1", growthSourceJSON(t, public), ownership, ownership, document, ed25519.Sign(private, document)})
	growthSourceWrite(t, s.directory, prefix+".result.json", struct {
		Schema          string                                       `json:"schema"`
		AdmissionSHA256 string                                       `json:"admissionSHA256"`
		Acknowledgement hostoperation.ControllerClaimAcknowledgement `json:"acknowledgement"`
	}{"DeploymentHostAdmissionResultV1", backupHash(document), hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: claim}})
	first := hostmongo.Snapshot{ReplicaSet: request.ReplicaSet, Node: request.MemberDNS + ":27017", RegistryID: strings.Repeat("1", 24), PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
	second := first
	second.ObservedAt = at.Add(time.Second)
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	heartbeat := hostoperation.PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: claim, ContainerID: strings.Repeat("d", 64), First: first, Second: second, VerifiedAt: at.Add(2 * time.Second)}
	report := growthRestoreInitialization{"HostControllerInitializationV1", heartbeat, false, false}
	growthSourceWrite(t, s.directory, prefix+".initialized.json", growthRestoreMilestone{"DeploymentHostMilestoneV1", hostoperation.ControllerFrame{Kind: "initialized", Document: growthSourceJSON(t, report)}})
	ready := growthSourceJSON(t, struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
	}{"HostControllerProtectionReadyV1", claim})
	growthSourceWrite(t, s.directory, prefix+".protection-ready.json", growthRestoreMilestone{"DeploymentHostMilestoneV1", hostoperation.ControllerFrame{Kind: "protection-ready", Document: ready}})
}

func growthRecoveryStorage(t *testing.T, s *diskGrowthSource, a control.DeploymentApproval, key ed25519.PrivateKey, request hostoperation.PBMStorageProtectionRequest, at time.Time, verified map[string][]byte) []byte {
	t.Helper()
	protection := growthRecoveryCopies(t, s, a, at)
	epoch := hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}
	intent := hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("b", 64), ConfigurationSHA256: request.ConfigurationSHA256, ManifestSHA256: request.ManifestSHA256, Epoch: epoch}
	var prior hostoperation.PBMStorageStepReceipt
	previous := ""
	for i, step := range hostoperation.PBMStorageSteps() {
		now := at.Add(time.Duration(i) * 10 * time.Millisecond)
		p := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Step: step, PreviousReceiptSHA256: previous, Protection: hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: request, ProtectionSHA256: backupHash(protection), ObservedAt: now, ValidUntil: now.Add(25 * time.Second)}}
		doc := growthSourceJSON(t, p)
		r := hostoperation.PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: step, ClaimSHA256: request.ClaimSHA256, ContainerID: request.ContainerID, ConfigurationSHA256: request.ConfigurationSHA256, PermitSHA256: backupHash(doc), PreviousReceiptSHA256: previous, StartedAt: now, CompletedAt: now, Complete: true, Progress: prior.Progress, Storage: prior.Storage}
		switch step {
		case "intent":
			r.Progress.CompletedStep, r.Progress.Intent = "prepare", intent
		case "insert":
			r.Progress.CompletedStep = "insert"
			r.Progress.InsertDispatched, r.Progress.InsertAcknowledged = true, true
			r.Progress.InsertDispatchedAt, r.Progress.InsertAcknowledgedAt = now, now
		case "readback", "record":
			r.Progress.CompletedStep = step
			r.Progress.Observed = hostmongo.PBMStorageSnapshot{ConfigID: intent.ConfigID, DocumentSHA256: intent.DocumentSHA256, ConfigurationSHA256: intent.ConfigurationSHA256, ManifestSHA256: intent.ManifestSHA256, Epoch: epoch, ClusterTime: epoch, ObservedAt: now}
			if step == "record" {
				r.Storage = hostoperation.PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: request.ClaimSHA256, ContainerID: request.ContainerID, ProtectionSHA256: p.Protection.ProtectionSHA256, Intent: intent, Observed: r.Progress.Observed}
			}
		case "verify":
			r.Progress.CompletedStep = "verify"
		}
		raw := growthSourceJSON(t, r)
		verified["storage."+step] = raw
		prefix := "host-admission-" + a.Scope().OperationID + ".protection.storage." + step
		owner := growthSourceOwner(t, a, now.Add(-time.Millisecond))
		growthSourceWrite(t, s.directory, "restore-host-session-"+a.Scope().OperationID+".storage-"+step+"-protection.json", json.RawMessage(protection))
		growthSourceWrite(t, s.directory, prefix+".intent.json", growthRestoreIntent{"DeploymentHostProtectionIntentV1", "storage", owner, owner, doc, ed25519.Sign(key, doc)})
		frame := growthSourceJSON(t, struct {
			Schema    string          `json:"schema"`
			Kind      string          `json:"kind"`
			Receipt   json.RawMessage `json:"receipt"`
			Succeeded bool            `json:"succeeded"`
			Terminal  bool            `json:"terminal"`
		}{"HostControllerProtectionResultV1", "storage", raw, true, false})
		growthSourceWrite(t, s.directory, prefix+".result.json", struct {
			Schema string
			Frame  hostoperation.ControllerFrame
		}{"DeploymentHostProtectionResultV1", hostoperation.ControllerFrame{Kind: "protection-result", Document: frame}})
		growthSourceWrite(t, s.directory, prefix+".verified.json", struct {
			Schema    string
			Ownership json.RawMessage
		}{"DeploymentHostProtectionVerifiedV1", owner})
		previous, prior = backupHash(raw), r
	}
	return growthSourceJSON(t, prior.Storage)
}

func TestDiskGrowthRecoveryRejectsContradictoryOriginalRecords(t *testing.T) {
	source, op, now := growthRecoveryFixture(t)
	if _, err := readDiskGrowthRecovery(source, op, now); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		file, field string
		value       any
	}{
		{"deployment-host-enrollment-" + source.approval.Scope().OperationID + ".guest.json", "instanceId", "1002"},
		{"deployment-operation-" + op + ".deployment-terminal-result.json", "Outcome", "failed-cleaned"},
		{"deployment-operation-" + op + ".deployment-terminal-intent.json", "OutcomesSHA256", strings.Repeat("0", 64)},
		{"restore-host-session-" + op + ".intent.json", "EnrollmentSHA256", strings.Repeat("0", 64)},
		{"restore-host-session-" + op + ".storage-record-protection.json", "Schema", "RestoreCopyProtectionV2"},
		{"restore-host-session-" + op + ".storage-record-protection.json", "Bucket", nil},
		{"restore-host-session-" + op + ".storage-record-protection.json", "Bucket", json.RawMessage(`{"name":"replacement","generation":"789"}`)},
		{"restore-host-session-" + op + ".storage-record-protection.json", "Copied", []RestoreObject{}},
		{"deployment-host-enrollment-" + op + ".outcome.json", "DispatchAttempted", false},
		{"deployment-host-enrollment-" + op + ".readback.json", "Succeeded", false},
		{"deployment-host-enrollment-" + op + ".intent.json", "ControllerKeySHA256", strings.Repeat("0", 64)},
		{"host-admission-" + op + ".result.json", "admissionSHA256", strings.Repeat("0", 64)},
		{"host-admission-" + op + ".protection.restore-base.intent.json", "Kind", "restore-pitr"},
	}
	for _, tc := range cases {
		t.Run(tc.file+tc.field, func(t *testing.T) {
			path := filepath.Join(source.directory.Path(), tc.file)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore fixture")
				}
			}()
			var fields map[string]json.RawMessage
			if json.Unmarshal(original, &fields) != nil || len(fields[tc.field]) == 0 {
				t.Fatal("field absent")
			}
			old := append([]byte(`"`+tc.field+`":`), fields[tc.field]...)
			next := append([]byte(`"`+tc.field+`":`), growthSourceJSON(t, tc.value)...)
			changed := bytes.Replace(original, old, next, 1)
			if bytes.Equal(changed, original) || os.WriteFile(path, changed, 0600) != nil {
				t.Fatal("fixture mutation")
			}
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
				t.Fatal("contradictory evidence accepted")
			}
		})
	}
	for _, fault := range []string{"missing", "duplicate", "unknown", "alias", "trailing", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(source.directory.Path(), "host-admission-"+op+".protection.storage.record.verified.json")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = os.Remove(path)
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore fixture")
				}
			}()
			changed := bytes.Clone(original)
			switch fault {
			case "missing":
				if os.Remove(path) != nil {
					t.Fatal("remove fixture")
				}
			case "duplicate":
				changed = append([]byte(`{"Schema":"DeploymentHostProtectionVerifiedV1",`), changed[1:]...)
			case "unknown":
				changed = append([]byte(`{"Unexpected":true,`), changed[1:]...)
			case "alias":
				changed = bytes.Replace(changed, []byte(`"Schema":`), []byte(`"schema":`), 1)
			case "trailing":
				changed = append(changed, []byte(`{}`)...)
			case "symlink":
				target := filepath.Join(t.TempDir(), "record.json")
				if os.WriteFile(target, original, 0600) != nil || os.Remove(path) != nil || os.Symlink(target, path) != nil {
					t.Fatal("symlink fixture")
				}
			}
			if fault != "missing" && fault != "symlink" && os.WriteFile(path, changed, 0600) != nil {
				t.Fatal("write fixture")
			}
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
				t.Fatal("malformed evidence accepted")
			}
		})
	}
	for _, fault := range []string{"progress point", "progress backup", "progress terminal", "canary", "base order", "changed backup", "missing cleanup", "foreign cleanup", "cleanup order"} {
		t.Run(fault, func(t *testing.T) {
			// Rewrite every copy and its enclosing result digest. The signed permit
			// remains intact: rejection must come from the actual receipt semantics.
			saved := map[string][]byte{}
			rewrite := func(name string, value any) {
				raw, err := os.ReadFile(filepath.Join(source.directory.Path(), name))
				if err != nil {
					t.Fatal(err)
				}
				saved[name] = raw
				growthSourceWrite(t, source.directory, name, value)
			}
			defer func() {
				for name, raw := range saved {
					if os.WriteFile(filepath.Join(source.directory.Path(), name), raw, 0600) != nil {
						t.Fatal("restore fixture")
					}
				}
			}()
			read := func(name string, value any) {
				raw, err := os.ReadFile(filepath.Join(source.directory.Path(), name))
				if err != nil || json.Unmarshal(raw, value) != nil {
					t.Fatal("read fixture", err)
				}
			}
			completionName := "deployment-operation-" + op + ".deployment-terminal-result.json"
			var completion growthRestoreCompletion
			read(completionName, &completion)
			r := &completion.Result.Restores[1]
			switch fault {
			case "progress point":
				r.Progress.PITR++
			case "progress backup":
				r.Progress.Backup = "ctrldb-" + strings.Repeat("0", 24)
			case "progress terminal":
				r.Progress.Terminal = false
			case "canary":
				r.Canaries.NewestAt = r.CompletedAt
				r.Canaries.Newest = r.CompletedAt.Format(time.RFC3339)
			case "base order":
				r.DispatchedAt = completion.Result.Restores[0].DispatchedAt.Add(-time.Second)
				r.RecoverySecs = int64(r.CompletedAt.Sub(r.DispatchedAt).Seconds())
			case "missing cleanup":
				completion.Result.Cleanup = completion.Result.Cleanup[:len(completion.Result.Cleanup)-1]
			case "foreign cleanup":
				completion.Result.Cleanup[0].Name = "foreign-instance"
			case "cleanup order":
				completion.Result.Cleanup[0], completion.Result.Cleanup[1] = completion.Result.Cleanup[1], completion.Result.Cleanup[0]
			case "changed backup":
				r.Backup.MetadataSHA256 = strings.Repeat("0", 64)
				r.Window.Backup = r.Backup
			}
			raw := growthSourceJSON(t, *r)
			rewrite(completionName, completion)
			terminalName := "deployment-operation-" + op + ".deployment-terminal-intent.json"
			var terminal struct {
				Schema, OperationID, OutcomesSHA256 string
				RecordedAt                          time.Time
			}
			read(terminalName, &terminal)
			terminal.OutcomesSHA256 = backupHash(growthSourceJSON(t, completion.Result))
			rewrite(terminalName, terminal)
			sessionName := "restore-host-session-" + op + ".outcome.json"
			var session struct {
				Schema   string
				Session  control.RestoreHostSessionResult
				Verified map[string][]byte
			}
			read(sessionName, &session)
			session.Session.Restores = completion.Result.Restores
			session.Verified["restore-pitr"] = raw
			rewrite(sessionName, session)
			frameName := "host-admission-" + op + ".protection.restore-pitr.result.json"
			var result struct {
				Schema string
				Frame  hostoperation.ControllerFrame
			}
			read(frameName, &result)
			result.Frame.Document = growthSourceJSON(t, struct {
				Schema    string          `json:"schema"`
				Kind      string          `json:"kind"`
				Receipt   json.RawMessage `json:"receipt"`
				Succeeded bool            `json:"succeeded"`
				Terminal  bool            `json:"terminal"`
			}{"HostControllerProtectionResultV1", "restore-pitr", raw, true, false})
			rewrite(frameName, result)
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
				t.Fatal("rehash concealed contradictory recovery evidence")
			}
		})
	}
	// The complete original fixture must remain usable after all faults.
	if _, err := readDiskGrowthRecovery(source, op, now); err != nil {
		t.Fatal(err)
	}
}

func TestDiskGrowthRecoveryRequiresCopyProtectionCustody(t *testing.T) {
	source, op, now := growthRecoveryFixture(t)
	evidence, err := readDiskGrowthRecovery(source, op, now)
	if err != nil {
		t.Fatal(err)
	}
	name := "restore-host-session-" + op + ".storage-record-protection.json"
	path := filepath.Join(source.directory.Path(), name)
	original, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(evidence.records.files[name], original) {
		t.Fatal("copy protection was omitted from retained recovery evidence", err)
	}
	for _, fault := range []string{"missing", "duplicate", "unknown", "alias", "trailing", "copied generation"} {
		t.Run(fault, func(t *testing.T) {
			defer func() {
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore evidence fixture")
				}
			}()
			changed := bytes.Clone(original)
			switch fault {
			case "missing":
				if os.Remove(path) != nil {
					t.Fatal("remove evidence fixture")
				}
			case "duplicate":
				changed = append([]byte(`{"Schema":"RestoreCopyProtectionV1",`), changed[1:]...)
			case "unknown":
				changed = append([]byte(`{"Unexpected":true,`), changed[1:]...)
			case "alias":
				changed = bytes.Replace(changed, []byte(`"Schema":`), []byte(`"schema":`), 1)
			case "trailing":
				changed = append(changed, []byte(`{}`)...)
			case "copied generation":
				changed = bytes.Replace(changed, []byte(`"generation":"900"`), []byte(`"generation":"901"`), 1)
			}
			if fault != "missing" && (bytes.Equal(changed, original) || os.WriteFile(path, changed, 0600) != nil) {
				t.Fatal("change evidence fixture")
			}
			if evidence.records.unchanged() {
				t.Fatal("changed protection retained recovery custody")
			}
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
				t.Fatal("missing or changed protection accepted")
			}
		})
	}
}

func TestDiskGrowthRecoveryRequiresEveryStorageStep(t *testing.T) {
	source, op, now := growthRecoveryFixture(t)
	if _, err := readDiskGrowthRecovery(source, op, now); err != nil {
		t.Fatal(err)
	}
	for _, step := range hostoperation.PBMStorageSteps() {
		prefix := "host-admission-" + op + ".protection.storage." + step
		for _, name := range []string{prefix + ".intent.json", prefix + ".result.json", prefix + ".verified.json", "restore-host-session-" + op + ".storage-" + step + "-protection.json"} {
			t.Run(step+"/"+name, func(t *testing.T) {
				path := filepath.Join(source.directory.Path(), name)
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}()
				if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
					t.Fatal("incomplete storage chain accepted")
				}
			})
		}
	}
	if _, err := readDiskGrowthRecovery(source, op, now); err != nil {
		t.Fatal("original chain was not preserved", err)
	}
}
