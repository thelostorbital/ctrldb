// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

type growthBootEvidence struct {
	grant   *hostoperation.SignedBootAuthorization
	storage host.PBMStorageConfiguration
}

// Historical enrollment and activation establish the exact target of a fresh
// native host observation. They never renew the original activation deadline or
// grant mutation authority. All loaded records enter the growth source digest.
func (s *diskGrowthSource) originalBootEvidence() (growthBootEvidence, error) {
	fail := func() (growthBootEvidence, error) { return growthBootEvidence{}, errDiskGrowthSource }
	if s == nil || !s.unchanged() {
		return fail()
	}
	op := s.approval.Scope().OperationID
	prefix := "deployment-host-enrollment-" + op
	var payload hostoperation.SessionEnrollmentInput
	var receipt hostoperation.SessionEnrollmentReceipt
	var readback struct {
		Verification hosttransport.EnrollmentVerification
		Succeeded    bool
	}
	if !s.read(prefix+".inputs.json", &payload) || payload.Schema != "HostSessionEnrollmentV1" || len(payload.PublicKey) != ed25519.PublicKeySize || !s.read(prefix+".receipt.json", &receipt) || !s.read(prefix+".readback.json", &readback) || !readback.Succeeded {
		return fail()
	}
	pin := backupHash(payload.PublicKey)
	verified, err := hostoperation.ParseRunnerInput(payload.RunnerInput, receipt.RecordedAt)
	if err != nil || verified.RestoreRehearsal() || !s.approval.ValidAt(receipt.RecordedAt) || receipt.RecordedAt.After(s.completion.CompletedAt) || readback.Verification.Schema != "HostEnrollmentVerificationV1" || readback.Verification.SessionKeySHA256 != pin || readback.Verification.InputSHA256 != backupHash(payload.RunnerInput) || !bytes.Equal(readback.Verification.Result, s.files[prefix+".receipt.json"]) || verified.VerifyEnrollment(readback.Verification.Intent, readback.Verification.Result, pin, receipt.RecordedAt) != nil {
		return fail()
	}
	var runner hostoperation.RunnerInput
	var plan struct{ Manifest json.RawMessage }
	if !canonicalGrowthRecord(payload.RunnerInput, &runner) || json.Unmarshal(s.plan.JSON(), &plan) != nil || !bytes.Equal(runner.Manifest, plan.Manifest) {
		return fail()
	}
	r := runner.Request
	cfg := verified.Configuration()
	if r.OperationID != op || r.Project != s.host.Project || r.Zone != s.host.Zone || r.InstanceID != s.host.Instance.ID || r.FilesystemUUID != s.volume.FilesystemUUID || r.BootDevice != s.host.Boot.Device || r.DataDevice != s.host.Data.Device || r.PlanSHA256 != s.approval.Scope().PlanSHA256 || r.BundleSHA256 != s.inputs.Executor.BundleSHA256 || r.ManifestSHA256 != cfg.Revision() || verified.StackDirectory() != s.inputs.StackDirectory || verified.DataMount() != s.inputs.DataMount {
		return fail()
	}
	var intent struct {
		Schema              string
		Ownership           json.RawMessage
		Document, Signature []byte
	}
	if !s.read("host-admission-"+op+".activation.intent.json", &intent) || intent.Schema != "DeploymentHostActivationIntentV1" {
		return fail()
	}
	grant, err := hostoperation.VerifyBootAuthorization(payload.PublicKey, intent.Document, intent.Signature, s.completion.CompletedAt)
	var boot hostoperation.BootAuthorization
	if err != nil || !canonicalGrowthRecord(intent.Document, &boot) || boot.OperationID != op || !s.approval.ValidAt(boot.IssuedAt) || boot.IssuedAt.Before(receipt.RecordedAt) {
		return fail()
	}
	original, err := s.originalInitialBucket("control")
	if err != nil {
		return fail()
	}
	c := grant.Configuration()
	target := hostlock.Target{Project: original.Identity.Project, ProjectNumber: s.number, Environment: s.approval.Scope().Environment, Bucket: original.Identity.Name, BucketGeneration: fmt.Sprint(original.Generation), BucketCreatedAt: original.TimeCreated}
	resources := hostoperation.BootResourceIdentity{Project: s.host.Project, ProjectNumber: s.number, Zone: s.host.Zone, InstanceName: s.host.Instance.Name, InstanceID: s.host.Instance.ID, ServiceAccount: cfg.HostServiceAccount(), BootDisk: hostoperation.BootDiskIdentity{Name: s.host.Boot.Name, ID: s.host.Boot.ID, DeviceName: s.host.Boot.Device}, DataDisk: hostoperation.BootDiskIdentity{Name: s.host.Data.Name, ID: s.host.Data.ID, DeviceName: s.host.Data.Device}}
	schedule, jitter := cfg.BackupSchedule()
	if c.Control != target || c.Resources != resources || c.PrivateAddress != cfg.PrivateAddress() || c.ReplicaSet != r.ReplicaSet || c.MemberDNS != r.MemberDNS || c.ManifestSHA256 != r.ManifestSHA256 || c.BundleSHA256 != r.BundleSHA256 || c.EngineSHA256 != r.EngineSHA256 || c.StackDirectory != s.inputs.StackDirectory || c.DataMount != s.inputs.DataMount || c.FilesystemUUID != s.volume.FilesystemUUID || c.BackupSchedule.Time != schedule || c.BackupSchedule.JitterMinutes != jitter {
		return fail()
	}
	var owner struct{ ObservedAt time.Time }
	if json.Unmarshal(intent.Ownership, &owner) != nil || !owner.ObservedAt.Before(boot.InstallBefore) {
		return fail()
	}
	var result struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}
	var outcome struct {
		Schema    string                         `json:"schema"`
		Receipt   hostoperation.ActivationResult `json:"receipt"`
		Succeeded bool                           `json:"succeeded"`
	}
	if !s.read("host-admission-"+op+".activation.result.json", &result) || result.Schema != "DeploymentHostActivationResultV1" || result.Frame.Kind != "activation-result" || len(result.Frame.Signature) != 0 || !canonicalGrowthRecord(result.Frame.Document, &outcome) || outcome.Schema != "HostControllerActivationResultV1" || !outcome.Succeeded || outcome.Receipt.RecordedAt.Before(boot.IssuedAt) || outcome.Receipt.RecordedAt.Before(owner.ObservedAt) || !s.historicalOwner(intent.Ownership, outcome.Receipt.RecordedAt) || !outcome.Receipt.RecordedAt.Before(boot.InstallBefore) || outcome.Receipt.RecordedAt.After(s.completion.CompletedAt) || !hostoperation.VerifyActivationResult(outcome.Receipt, boot.ClaimSHA256, intent.Document, pin, outcome.Receipt.RecordedAt) {
		return fail()
	}
	storage, err := host.RenderProvisionedPBMStorage(cfg)
	if err != nil || !s.unchanged() {
		return fail()
	}
	return growthBootEvidence{grant, storage}, nil
}
