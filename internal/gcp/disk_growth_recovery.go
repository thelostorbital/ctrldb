// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errDiskGrowthRecovery = errors.New("disk growth requires an unchanged, recent verified restore of this deployment")

// Historical restore proof cannot establish that the source backup still
// exists. The growth gate must separately read the exact protected generation,
// its backup files and PITR coverage before issuing any mutation authority.
type diskGrowthRecovery struct {
	records                *diskGrowthSource
	review                 provision.RestoreReview
	digest                 string
	verifiedAt, validUntil time.Time
	originalObjects        []RestoreObject
	bucket                 control.BucketDescriptor
	replica                string
	base                   hostmongo.Timestamp
	point                  uint32
}

type growthRestoreCompletion struct {
	Schema, OperationID, Outcome, ReleasedSHA256 string
	Released                                     control.ProviderObjectDescriptorV1
	Result                                       RestoreRehearsalResult
	CompletedAt                                  time.Time
}

type growthRestoreIntent struct {
	Schema, Kind                       string
	IssuedOwnership, DispatchOwnership json.RawMessage
	Document, Signature                []byte
}

func readDiskGrowthRecovery(source *diskGrowthSource, operation string, now time.Time) (*diskGrowthRecovery, error) {
	stage := "approval"
	fail := func() (*diskGrowthRecovery, error) { return nil, fmt.Errorf("%w: %s", errDiskGrowthRecovery, stage) }
	if source == nil || !source.unchanged() || !growthOperationPattern.MatchString(operation) || operation == source.approval.Scope().OperationID || !iamValidUTC(now) {
		return fail()
	}
	records := &diskGrowthSource{directory: source.directory, filesMu: &sync.Mutex{}, files: map[string][]byte{}}
	name := "deployment-approval-" + operation + ".json"
	raw, err := records.directory.ReadRecord(name, control.MaxEnvelopeBytes)
	if err != nil {
		return fail()
	}
	records.approval, err = control.ParseDeploymentApproval(raw)
	if err != nil {
		return fail()
	}
	review, err := records.approval.ReviewedRestore()
	a := source.approval
	if err != nil || review.OperationID != operation || review.ApplyOperationID != a.Scope().OperationID || review.ApplyApprovalSHA256 != a.Scope().EnvelopeSHA256 || !review.ApplyApprovedAt.Equal(approvedAt(a)) || !bytes.Equal(review.ApplyPlan, a.PlanJSON()) || review.Account != a.Scope().Account || review.Project != a.Scope().Project || review.Environment != a.Scope().Environment || review.ProjectNumber != source.number || review.CreatedAt.Before(source.completion.CompletedAt) {
		return fail()
	}
	records.files[name] = bytes.Clone(raw)
	stage = "original source host and backup namespace"
	var guest hosttransport.GuestIdentity
	var instance instanceExpectedBody
	var manifest struct {
		Manifest struct {
			Spec struct {
				PBM struct {
					Bucket string `json:"bucket"`
					Prefix string `json:"prefix"`
				} `json:"pbm"`
			} `json:"spec"`
		} `json:"manifest"`
	}
	if !records.read("deployment-host-enrollment-"+a.Scope().OperationID+".guest.json", &guest) || json.Unmarshal(source.instance.target.Body, &instance) != nil || len(instance.NetworkInterfaces) != 1 || json.Unmarshal(a.PlanJSON(), &manifest) != nil || guest.Schema != "HostGuestIdentityV1" || guest.Project != source.inputs.Project || guest.Zone != "projects/"+source.number+"/zones/"+source.inputs.Zone || guest.InstanceID != source.host.Instance.ID || guest.Instance != source.inputs.Instance || guest.PrivateAddress != instance.NetworkInterfaces[0].NetworkIP || review.Source.Member != guest.Hostname+":27017" || review.Source.Instance != guest.Instance || review.Source.Bucket != manifest.Manifest.Spec.PBM.Bucket || review.Source.Prefix != manifest.Manifest.Spec.PBM.Prefix {
		return fail()
	}

	stage = "original protected backup bucket"
	bucket, err := source.originalBackupBucket("backup")
	if err != nil || bucket.Identity.Name != review.Source.Bucket || fmt.Sprint(bucket.Generation) != review.Source.BucketGeneration || bucket.TimeCreated.After(review.Backup.MetadataCreated) {
		return fail()
	}
	stage = "completed rehearsal and release"
	var completion growthRestoreCompletion
	prefix := "deployment-operation-" + operation
	if !records.read(prefix+".deployment-terminal-result.json", &completion) {
		return fail()
	}
	c := completion
	// The writer records Result before setting its in-memory Released flag.
	if c.Schema != "RestoreRehearsalCompletionV1" || c.OperationID != operation || c.Outcome != "verified" || c.Result.Released || len(c.Result.Restores) != 2 || !records.approval.ValidAt(c.CompletedAt) || c.CompletedAt.After(now) || !storageSHA256Pattern.MatchString(c.ReleasedSHA256) || c.Released.Generation == 0 || c.Released.Size <= 0 || c.Released.TimeCreated.Before(approvedAt(records.approval)) || c.Released.TimeCreated.After(c.CompletedAt) {
		return fail()
	}
	records.completion.CompletedAt = c.CompletedAt
	var terminal struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}
	encoded, err := json.Marshal(c.Result)
	if err != nil || !records.read(prefix+".deployment-terminal-intent.json", &terminal) || terminal.Schema != "DeploymentTerminalIntentV1" || terminal.OperationID != operation || terminal.OutcomesSHA256 != backupHash(encoded) || !records.approval.ValidAt(terminal.RecordedAt) || terminal.RecordedAt.After(c.Released.TimeCreated) {
		return fail()
	}
	if !validGrowthRestoreCleanup(review, c.Result.Cleanup) {
		return fail()
	}
	stage = "restore session"
	var session struct {
		Schema   string
		Session  control.RestoreHostSessionResult
		Verified map[string][]byte
	}
	if !records.read("restore-host-session-"+operation+".outcome.json", &session) || session.Schema != "RestoreHostSessionOutcomeV1" || session.Session.HasFailureDiagnostic() || !session.Session.AdmissionDispatched || !session.Session.ClaimRecorded || !session.Session.Initialized || session.Session.Completed != len(hostoperation.RestoreKinds()) || !sameGrowthRecord(session.Session.Restores, c.Result.Restores) || len(session.Verified) != 3+len(hostoperation.PBMStorageSteps()) {
		return fail()
	}
	stage = "enrolled restore target"
	public, runner, err := readGrowthRestoreEnrollment(records, review)
	if err != nil {
		return fail()
	}
	target, _, err := review.Target()
	if err != nil {
		return fail()
	}
	storage, err := host.RenderProvisionedPBMStorage(target.Configuration)
	if err != nil {
		return fail()
	}
	stage = "admitted restore claim"
	heartbeat, err := readGrowthRestoreAdmission(records, public, runner)
	if err != nil {
		return fail()
	}
	stage = "signed restore evidence"
	var prior hostoperation.RestoreRehearsalPermit
	for i, kind := range []string{"restore-base", "restore-pitr"} {
		receipt := c.Result.Restores[i]
		receiptRaw, err := json.Marshal(receipt)
		if err != nil || !bytes.Equal(receiptRaw, session.Verified[kind]) {
			return fail()
		}
		p, err := readGrowthRestorePermit(records, public, kind, receiptRaw)
		if err != nil {
			return fail()
		}
		q, r := p.Request, runner.Request
		if q.ClaimSHA256 != heartbeat.ClaimSHA256 || q.ContainerID != heartbeat.ContainerID || p.ObservedAt.Before(heartbeat.VerifiedAt) || p.BackupName != review.Backup.Name || p.SourceMember != review.Source.Member || q.Project != r.Project || q.Zone != r.Zone || q.InstanceID != r.InstanceID || q.InstanceID == source.host.Instance.ID || q.ManifestSHA256 != r.ManifestSHA256 || q.ConfigurationSHA256 != storage.SHA256() || !q.ExpiresAt.Equal(r.ExpiresAt) || receipt.Backup.LastWrite.Seconds != review.Backup.LastWriteSeconds || receipt.CompletedAt.After(terminal.RecordedAt) {
			return fail()
		}
		if i == 1 {
			base := c.Result.Restores[0]
			if p.Request != prior.Request || p.ObservedAt.Before(base.CompletedAt) || receipt.DispatchedAt.Before(base.CompletedAt) || base.Window == nil || p.OplogSeconds <= base.Backup.LastWrite.Seconds || p.OplogSeconds > base.Window.End.Seconds {
				return fail()
			}
			// A later catalogue read has a different ObservedAt, but the copied
			// backup's identity, bytes and recovery bounds must remain identical.
			b := receipt.Backup
			b.ObservedAt = base.Backup.ObservedAt
			if b != base.Backup {
				return fail()
			}
		}
		if i == 0 && !readGrowthRestoreStorage(records, public, storage, p, session.Verified) {
			return fail()
		}
		prior = p
	}
	stage = "original backup copy generations"
	originalObjects, err := readGrowthRestoreCopies(records, review)
	if err != nil {
		return fail()
	}
	stage = "recovery age and unchanged records"
	var policy struct {
		Manifest struct {
			Spec struct {
				PBM struct {
					Retention struct {
						Days int `json:"verificationMaxAgeDays"`
					} `json:"retention"`
				} `json:"pbm"`
			} `json:"spec"`
		} `json:"manifest"`
	}
	if json.Unmarshal(a.PlanJSON(), &policy) != nil || policy.Manifest.Spec.PBM.Retention.Days < 1 || policy.Manifest.Spec.PBM.Retention.Days > 36500 {
		return fail()
	}
	verified := c.Result.Restores[1].CompletedAt
	until := verified.AddDate(0, 0, policy.Manifest.Spec.PBM.Retention.Days)
	if now.Before(verified) || !now.Before(until) || !records.unchanged() || !source.unchanged() {
		return fail()
	}
	// Bind the full checked snapshot, including its signed permits and original
	// enrollment, rather than a bare self-reported completion flag.
	bundle, err := json.Marshal(struct {
		Schema         string
		Records        map[string][]byte
		OriginalBucket control.BucketDescriptor
	}{"DiskGrowthRecoveryRecordsV2", records.files, bucket})
	if err != nil {
		return fail()
	}
	return &diskGrowthRecovery{records, review, backupHash(bundle), verified, until, originalObjects, bucket, runner.Request.ReplicaSet, c.Result.Restores[0].Backup.LastWrite, c.Result.Restores[1].Restore.Intent.OplogSeconds}, nil
}

func readGrowthRestoreEnrollment(s *diskGrowthSource, review provision.RestoreReview) ([]byte, hostoperation.RunnerInput, error) {
	fail := func() ([]byte, hostoperation.RunnerInput, error) {
		return nil, hostoperation.RunnerInput{}, errDiskGrowthRecovery
	}
	op := review.OperationID
	prefix := "deployment-host-enrollment-" + op
	var payload hostoperation.SessionEnrollmentInput
	var runner hostoperation.RunnerInput
	var intent struct {
		Schema, VolumeSHA256, RuntimeSHA256, ControllerKeySHA256 string
		Deadline, SessionExpiresAt                               time.Time
	}
	var verified struct {
		Schema       string
		Guest        hosttransport.GuestIdentity
		Verification hosttransport.EnrollmentVerification
		Ownership    json.RawMessage
	}
	var session struct {
		Schema, EnrollmentSHA256 string
		ExpiresAt                time.Time
	}
	if !s.read(prefix+".inputs.json", &payload) || payload.Schema != "HostSessionEnrollmentV1" || len(payload.PublicKey) != ed25519.PublicKeySize || !canonicalGrowthRecord(payload.RunnerInput, &runner) || !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".verified.json", &verified) || !s.read("restore-host-session-"+op+".intent.json", &session) {
		return fail()
	}
	v, q := verified.Verification, runner.Request
	var result hostoperation.SessionEnrollmentReceipt
	if !canonicalGrowthRecord(v.Result, &result) {
		return fail()
	}
	checked, err := hostoperation.ParseRunnerInput(payload.RunnerInput, result.RecordedAt)
	target, plan, targetErr := review.Target()
	if err != nil || targetErr != nil || !checked.RestoreRehearsal() || !bytes.Equal(runner.Manifest, target.Configuration.Manifest().JSON()) || q.OperationID != op || q.Project != review.Project || q.Zone != target.Configuration.Zone() || q.PlanSHA256 != s.approval.Scope().PlanSHA256 || q.InstanceID == "" || verified.Guest.Schema != "HostGuestIdentityV1" || verified.Guest.InstanceID != q.InstanceID || verified.Guest.Project != q.Project || verified.Guest.Zone != "projects/"+review.ProjectNumber+"/zones/"+q.Zone || verified.Guest.PrivateAddress != target.Configuration.PrivateAddress() || q.MemberDNS != verified.Guest.Hostname || verified.Guest.Instance != target.Instance {
		return fail()
	}
	inputs, err := plan.HostBootstrap(review.CreatedAt)
	pin := backupHash(payload.PublicKey)
	if err != nil || inputs.Executor.BundleSHA256 != q.BundleSHA256 || intent.Schema != "DeploymentHostEnrollmentIntentV1" || intent.ControllerKeySHA256 != pin || !intent.SessionExpiresAt.Equal(q.ExpiresAt) || !storageSHA256Pattern.MatchString(intent.VolumeSHA256) || !storageSHA256Pattern.MatchString(intent.RuntimeSHA256) || result.RecordedAt.Before(approvedAt(s.approval)) || !result.RecordedAt.Before(intent.Deadline) || q.ExpiresAt.After(s.approval.ValidUntil()) || intent.Deadline.After(s.approval.ValidUntil()) || verified.Schema != "RestoreHostEnrollmentVerifiedV1" || v.Schema != "HostEnrollmentVerificationV1" || v.SessionKeySHA256 != pin || v.InputSHA256 != backupHash(payload.RunnerInput) || checked.VerifyEnrollment(v.Intent, v.Result, pin, result.RecordedAt) != nil || !s.historicalVerificationOwner(verified.Ownership, result.RecordedAt) {
		return fail()
	}
	if session.Schema != "RestoreHostSessionIntentV1" || session.EnrollmentSHA256 != backupHash(s.file(prefix+".verified.json")) || !session.ExpiresAt.Equal(q.ExpiresAt) {
		return fail()
	}
	var outcome hosttransport.EnrollmentOutcome
	var readback struct {
		Verification hosttransport.EnrollmentVerification
		Succeeded    bool
	}
	var receipt hostoperation.SessionEnrollmentReceipt
	if !s.read(prefix+".outcome.json", &outcome) || !outcome.DispatchAttempted || outcome.Receipt == nil || *outcome.Receipt != result || !s.read(prefix+".receipt.json", &receipt) || receipt != result || !s.read(prefix+".readback.json", &readback) || !readback.Succeeded || !sameGrowthRecord(readback.Verification, v) {
		return fail()
	}
	return payload.PublicKey, runner, nil
}

func readGrowthRestorePermit(s *diskGrowthSource, public []byte, kind string, receiptRaw []byte) (hostoperation.RestoreRehearsalPermit, error) {
	fail := func() (hostoperation.RestoreRehearsalPermit, error) {
		return hostoperation.RestoreRehearsalPermit{}, errDiskGrowthRecovery
	}
	prefix := "host-admission-" + s.approval.Scope().OperationID + ".protection." + kind
	var intent growthRestoreIntent
	var result struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}
	var verified struct {
		Schema    string
		Ownership json.RawMessage
	}
	var frame struct {
		Schema    string          `json:"schema"`
		Kind      string          `json:"kind"`
		Receipt   json.RawMessage `json:"receipt"`
		Succeeded bool            `json:"succeeded"`
		Terminal  bool            `json:"terminal"`
	}
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verified.json", &verified) || intent.Schema != "DeploymentHostProtectionIntentV1" || intent.Kind != kind || result.Schema != "DeploymentHostProtectionResultV1" || result.Frame.Kind != "protection-result" || len(result.Frame.Signature) != 0 || !canonicalGrowthRecord(result.Frame.Document, &frame) || frame.Schema != "HostControllerProtectionResultV1" || frame.Kind != kind || !frame.Succeeded || frame.Terminal || !bytes.Equal(frame.Receipt, receiptRaw) || verified.Schema != "DeploymentHostProtectionVerifiedV1" {
		return fail()
	}
	var p hostoperation.RestoreRehearsalPermit
	var receipt hostoperation.RestoreRehearsalReceipt
	if !canonicalGrowthRecord(intent.Document, &p) || !canonicalGrowthRecord(receiptRaw, &receipt) || p.Kind != kind {
		return fail()
	}
	signed, err := hostoperation.VerifyRestoreRehearsalPermit(public, intent.Document, intent.Signature, p.ObservedAt)
	if err != nil || signed.ValidateRestoreReceipt(receiptRaw, true) != nil || !s.historicalOwner(intent.IssuedOwnership, p.ObservedAt) || !s.historicalOwner(intent.DispatchOwnership, receipt.DispatchedAt) || !s.historicalVerificationOwner(verified.Ownership, receipt.CompletedAt) {
		return fail()
	}
	return p, nil
}

type growthRestoreAdmissionIntent struct {
	Schema            string          `json:"schema"`
	Prepared          []byte          `json:"prepared"`
	IssuedOwnership   json.RawMessage `json:"issuedOwnership"`
	DispatchOwnership json.RawMessage `json:"dispatchOwnership"`
	Document          []byte          `json:"document"`
	Signature         []byte          `json:"signature"`
}

type growthRestoreInitialization struct {
	Schema                   string                            `json:"schema"`
	Heartbeat                hostoperation.PBMHeartbeatReceipt `json:"heartbeat"`
	BackupProtectionVerified bool                              `json:"backupProtectionVerified"`
	ClaimReleased            bool                              `json:"claimReleased"`
}

type growthRestoreMilestone struct {
	Schema string                        `json:"schema"`
	Frame  hostoperation.ControllerFrame `json:"frame"`
}

func readGrowthRestoreAdmission(s *diskGrowthSource, public []byte, runner hostoperation.RunnerInput) (hostoperation.PBMHeartbeatReceipt, error) {
	fail := func() (hostoperation.PBMHeartbeatReceipt, error) {
		return hostoperation.PBMHeartbeatReceipt{}, errDiskGrowthRecovery
	}
	prefix := "host-admission-" + s.approval.Scope().OperationID
	var intent growthRestoreAdmissionIntent
	var result struct {
		Schema          string                                       `json:"schema"`
		AdmissionSHA256 string                                       `json:"admissionSHA256"`
		Acknowledgement hostoperation.ControllerClaimAcknowledgement `json:"acknowledgement"`
	}
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || intent.Schema != "DeploymentHostAdmissionIntentV1" || result.Schema != "DeploymentHostAdmissionResultV1" || result.AdmissionSHA256 != backupHash(intent.Document) || result.Acknowledgement.Schema != "HostControllerClaimV1" || !storageSHA256Pattern.MatchString(result.Acknowledgement.ClaimSHA256) {
		return fail()
	}
	var admission hostoperation.InitializationAdmission
	if !canonicalGrowthRecord(intent.Document, &admission) {
		return fail()
	}
	if _, err := hostoperation.VerifyAdmission(public, intent.Document, intent.Signature, admission.ObservedAt); err != nil {
		return fail()
	}
	encoded, err := json.Marshal(runner)
	if err != nil {
		return fail()
	}
	checked, err := hostoperation.ParseRunnerInput(encoded, admission.ObservedAt)
	if err != nil {
		return fail()
	}
	// The issued owner is the lock write observed at its own heartbeat; storage
	// creates that object seconds later, so it is checked at the later of the
	// two like the dispatch owner (live attempt 156, restore 3 admission).
	prepared, err := checked.VerifyPreparedInitialization(intent.Prepared, admission.ObservedAt)
	if err != nil || !sameGrowthRecord(prepared.Request, admission.Request) || admission.OwnershipSHA256 != backupHash(intent.IssuedOwnership) || !s.historicalVerificationOwner(intent.IssuedOwnership, admission.ObservedAt) || !s.historicalVerificationOwner(intent.DispatchOwnership, admission.ObservedAt) {
		return fail()
	}
	var dispatched struct {
		ObservedAt time.Time                          `json:"observedAt"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
	}
	if json.Unmarshal(intent.DispatchOwnership, &dispatched) != nil || !dispatched.ObservedAt.Before(admission.ValidUntil) || !dispatched.Descriptor.TimeCreated.Before(admission.ValidUntil) {
		return fail()
	}
	var initialized, ready growthRestoreMilestone
	var report growthRestoreInitialization
	var protected struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
	}
	if !s.read(prefix+".initialized.json", &initialized) || !s.read(prefix+".protection-ready.json", &ready) || initialized.Schema != "DeploymentHostMilestoneV1" || ready.Schema != initialized.Schema || initialized.Frame.Kind != "initialized" || ready.Frame.Kind != "protection-ready" || len(initialized.Frame.Signature) != 0 || len(ready.Frame.Signature) != 0 || !canonicalGrowthRecord(initialized.Frame.Document, &report) || !canonicalGrowthRecord(ready.Frame.Document, &protected) {
		return fail()
	}
	h := report.Heartbeat
	if report.Schema != "HostControllerInitializationV1" || report.BackupProtectionVerified || report.ClaimReleased || h.Schema != "HostPBMHeartbeatV1" || h.ClaimSHA256 != result.Acknowledgement.ClaimSHA256 || !storageSHA256Pattern.MatchString(h.ContainerID) || protected.Schema != "HostControllerProtectionReadyV1" || protected.ClaimSHA256 != h.ClaimSHA256 || h.VerifiedAt.After(s.completion.CompletedAt) || hostmongo.VerifyHeartbeatReport(h.First, h.Second, hostmongo.Identity{ReplicaSet: runner.Request.ReplicaSet, MemberDNS: runner.Request.MemberDNS}, admission.ObservedAt, h.VerifiedAt, h.VerifiedAt) != nil {
		return fail()
	}
	return h, nil
}

func growthRestoreCleanupShape(review provision.RestoreReview) ([]TeardownOutcome, error) {
	target, plan, err := review.Target()
	if err != nil {
		return nil, err
	}
	requests, err := restoreTargetRequests(plan, review.CreatedAt)
	if err != nil {
		return nil, err
	}
	var role provision.HostReadRoleBody
	var firewall struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(requests.role.Body, &role) != nil || json.Unmarshal(requests.firewall.Body, &firewall) != nil || role.RoleID == "" || firewall.Name == "" {
		return nil, errDiskGrowthRecovery
	}
	name := "projects/" + review.Project + "/roles/" + role.RoleID
	return []TeardownOutcome{
		{Step: "cleanup-restore-instance-protection", Kind: "compute-instance-protection", Name: target.Instance},
		{Step: "cleanup-restore-instance", Kind: "compute-instance", Name: target.Instance},
		{Step: "cleanup-restore-data-disk", Kind: "compute-disk", Name: target.DataDisk},
		{Step: "cleanup-restore-boot-disk", Kind: "compute-disk", Name: target.BootDisk},
		{Step: "cleanup-restore-address", Kind: "compute-address", Name: target.Address},
		{Step: "cleanup-restore-firewall", Kind: "compute-firewall-admin", Name: firewall.Name},
		{Step: "cleanup-restore-read-binding", Kind: "project-binding", Name: name},
		{Step: "cleanup-restore-read-role", Kind: "iam-role", Name: name},
		{Step: "cleanup-restore-bucket", Kind: teardownBucketContents, Name: target.Bucket},
		{Step: "cleanup-restore-identity", Kind: "service-account", Name: target.ServiceAccount},
	}, nil
}

func validGrowthRestoreCleanup(review provision.RestoreReview, outcomes []TeardownOutcome) bool {
	expected, err := growthRestoreCleanupShape(review)
	if err != nil || len(outcomes) != len(expected) {
		return false
	}
	for i, got := range outcomes {
		if !validTeardownOutcomeState(got) {
			return false
		}
		got.State = ""
		if got != expected[i] {
			return false
		}
	}
	return true
}

func readGrowthRestoreStorage(s *diskGrowthSource, public []byte, desired host.PBMStorageConfiguration, base hostoperation.RestoreRehearsalPermit, receipts map[string][]byte) bool {
	var chain hostoperation.PBMStorageStepChain
	var originalProtection restoreCopyProtection
	for _, step := range hostoperation.PBMStorageSteps() {
		prefix := "host-admission-" + s.approval.Scope().OperationID + ".protection.storage." + step
		var intent growthRestoreIntent
		var result struct {
			Schema string
			Frame  hostoperation.ControllerFrame
		}
		var verified struct {
			Schema    string
			Ownership json.RawMessage
		}
		var frame struct {
			Schema    string          `json:"schema"`
			Kind      string          `json:"kind"`
			Receipt   json.RawMessage `json:"receipt"`
			Succeeded bool            `json:"succeeded"`
			Terminal  bool            `json:"terminal"`
		}
		var permit hostoperation.PBMStorageStepProtectionPermit
		var receipt hostoperation.PBMStorageStepReceipt
		var protection restoreCopyProtection
		if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verified.json", &verified) || intent.Schema != "DeploymentHostProtectionIntentV1" || intent.Kind != "storage" || result.Schema != "DeploymentHostProtectionResultV1" || result.Frame.Kind != "protection-result" || len(result.Frame.Signature) != 0 || !canonicalGrowthRecord(result.Frame.Document, &frame) || frame.Schema != "HostControllerProtectionResultV1" || frame.Kind != "storage" || !frame.Succeeded || frame.Terminal || !bytes.Equal(frame.Receipt, receipts["storage."+step]) || verified.Schema != "DeploymentHostProtectionVerifiedV1" || !canonicalGrowthRecord(intent.Document, &permit) || !canonicalGrowthRecord(frame.Receipt, &receipt) {
			return false
		}
		protectionName := "restore-host-session-" + s.approval.Scope().OperationID + ".storage-" + step + "-protection.json"
		if !s.read(protectionName, &protection) || protection.Schema != "RestoreCopyProtectionV1" || len(protection.Bucket) == 0 || bytes.Equal(protection.Bucket, []byte("null")) || len(protection.Copied) == 0 || len(protection.Copied) > restoreMaxCopyObjects || backupHash(s.file(protectionName)) != permit.Protection.ProtectionSHA256 {
			return false
		}
		if step == "admit" {
			originalProtection = protection
		} else if !sameGrowthRecord(originalProtection, protection) {
			return false
		}
		p := permit.Protection
		signed, err := hostoperation.VerifyPBMStorageStepPermit(public, intent.Document, intent.Signature, p.ObservedAt)
		if err != nil || p.Request != base.Request || p.ObservedAt.After(base.ObservedAt) || !s.historicalOwner(intent.IssuedOwnership, p.ObservedAt) || !s.historicalVerificationOwner(intent.DispatchOwnership, receipt.StartedAt) || !s.historicalVerificationOwner(verified.Ownership, receipt.CompletedAt) {
			return false
		}
		chain, err = chain.AcceptReceipt(signed, frame.Receipt, desired, base.Request, backupHash(public), base.ObservedAt)
		if err != nil {
			return false
		}
	}
	normalized, err := json.Marshal(chain.FinalStorageReceipt())
	return err == nil && chain.Complete() && bytes.Equal(normalized, receipts["storage"])
}
