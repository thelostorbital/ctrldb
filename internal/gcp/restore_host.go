// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errRestoreHost = errors.New("restore target host preparation stopped; preserve records, delete the target from them and investigate; do not retry")

// restoreHostEnvironment is the restore rehearsal's hostStageEnvironment: the
// isolated target it created and verified, the rehearsal's continuous owner
// and the reviewed target plan. Every stage call revalidates the target's
// recorded incarnations, the operator's host permissions and ownership.
type restoreHostEnvironment struct {
	mu            sync.Mutex
	read          *ReadClient
	approval      control.DeploymentApproval
	review        provision.RestoreReview
	plan          provision.Plan
	configuration config.ProvisioningConfiguration
	inputs        provision.HostBootstrapInputs
	binding       *control.DeploymentOwnership
	directory     control.StateDirectory
	base          teardownTarget
	in            restoreCreateInput
	target        restoreTargetState
	vm            ComputeIdentity
	projectNumber string
	failed        bool
	// stages names each live stage by its installer; limits bound refreshes.
	stages map[*deploymentHostInstaller]string
	// verified holds each completed stage's verified record.
	verified map[string][]byte
	journals map[string]*deploymentWriteJournalFiles
}

func (e *restoreHostEnvironment) stageClient() *ReadClient { return e.read }
func (e *restoreHostEnvironment) stageOperation() control.DeploymentOwnershipScope {
	return e.approval.Scope()
}
func (e *restoreHostEnvironment) stageDirectory() control.StateDirectory { return e.directory }
func (e *restoreHostEnvironment) stageVM() ComputeIdentity               { return e.vm }

// stageCurrent rechecks continuous ownership and the approved restore.
func (e *restoreHostEnvironment) stageCurrent(ctx context.Context) bool {
	e.mu.Lock()
	failed := e.failed
	e.mu.Unlock()
	if failed || ctx == nil || ctx.Err() != nil {
		return false
	}
	evidence, err := e.binding.Observe(ctx)
	now := e.read.clock().UTC()
	return err == nil && evidence.FreshAt(now) && e.approval.ValidAt(now) && ctx.Err() == nil
}

func (e *restoreHostEnvironment) poison() {
	e.mu.Lock()
	e.failed = true
	e.mu.Unlock()
}

// priorVerified reports that every named earlier stage's verified record is
// unchanged on disk and in memory.
func (e *restoreHostEnvironment) priorVerified(stages ...string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, stage := range stages {
		j := e.journals[stage]
		if j == nil || !j.unchanged() || len(e.verified[stage]) == 0 || !bytes.Equal(j.records["verified"].data, e.verified[stage]) {
			return false
		}
	}
	return !e.failed
}

// stageRevalidate is the full revalidation of one host stage call: current
// ownership, the unchanged reviewed inputs, each recorded target incarnation
// with its isolation properties, the project and the operator's host access.
func (e *restoreHostEnvironment) stageRevalidate(ctx context.Context, s *deploymentHostInstaller) (_ time.Time, err error) {
	defer func() {
		if err != nil {
			e.poison()
		}
	}()
	e.mu.Lock()
	kind, failed := e.stages[s], e.failed
	e.mu.Unlock()
	if failed || kind == "" || ctx == nil || ctx.Err() != nil || s.journal == nil || !s.journal.unchanged() || s.inputs != e.inputs {
		return time.Time{}, errRestoreHost
	}
	c := e.read
	now := c.clock().UTC()
	if !now.Before(s.deadline) || !e.approval.ValidAt(now) {
		return time.Time{}, errRestoreHost
	}
	evidence, err := e.binding.Observe(ctx)
	// Observe may renew the lease, producing evidence observed after the
	// clock read above; judge freshness at a time read after it returns (live
	// attempt 139: the first revalidation after a three-minute restore install
	// renewed and was refused when judged at the earlier time).
	now = c.clock().UTC()
	if err != nil || !evidence.FreshAt(now) || !now.Before(s.deadline) || !e.approval.ValidAt(now) {
		return time.Time{}, errRestoreHost
	}
	limit := uint32(8)
	if kind == "restore-session" {
		limit = 128
	}
	if s.revalidations >= limit {
		return time.Time{}, errRestoreHost
	}
	s.revalidations++
	stage := fmt.Sprintf("%s-%d", kind, s.revalidations)
	until := s.deadline
	for _, limit := range []time.Time{e.approval.ValidUntil(), now.Add(c.evidenceTTL)} {
		if limit.Before(until) {
			until = limit
		}
	}
	before, err := e.observeTarget(ctx)
	if err != nil {
		return time.Time{}, err
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: e.inputs.Account, project: e.inputs.Project, zone: e.inputs.Zone})
	if err != nil || common.projectNumber != e.projectNumber {
		return time.Time{}, errRestoreHost
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return time.Time{}, err
	}
	var probes []backupAccessProbe
	vm := "projects/" + e.inputs.Project + "/zones/" + e.inputs.Zone + "/instances/" + e.inputs.Instance
	for _, permission := range []string{"compute.instances.osAdminLogin", "compute.instances.getSerialPortOutput"} {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: kind, Principal: e.inputs.Account, Permission: permission, FullResourceName: "//compute.googleapis.com/" + vm, ResourceName: vm, ResourceType: "compute.googleapis.com/Instance", ResourceService: "compute.googleapis.com"}, Expectation: backupAccessGranted})
	}
	sa := "projects/" + e.inputs.Project + "/serviceAccounts/" + e.inputs.ServiceAccount
	probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: kind, Principal: e.inputs.Account, Permission: "iam.serviceAccounts.actAs", FullResourceName: "//iam.googleapis.com/" + sa, ResourceName: sa, ResourceType: "iam.googleapis.com/ServiceAccount", ResourceService: "iam.googleapis.com"}, Expectation: backupAccessGranted})
	var previous []byte
	for pass := range 2 {
		decisions, err := reader.readDecisions(ctx, probes)
		if err != nil {
			return time.Time{}, err
		}
		raw, _ := json.Marshal(decisions)
		if pass > 0 && !bytes.Equal(previous, raw) {
			return time.Time{}, errRestoreHost
		}
		previous = raw
	}
	after, err := e.observeTarget(ctx)
	if err != nil || !bytes.Equal(before, after) || !s.journal.unchanged() || !e.stageCurrent(ctx) {
		return time.Time{}, errRestoreHost
	}
	if err := s.journal.write(stage, struct {
		Schema                         string
		Target, Permissions, Ownership json.RawMessage
		ValidUntil                     time.Time
	}{"RestoreHostStageAdmissionV1", after, previous, evidence.JSON(), until}); err != nil {
		return time.Time{}, err
	}
	if ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return time.Time{}, errRestoreHost
	}
	return until, nil
}

// observeTarget reads every created resource by its recorded identity, twice,
// and rechecks the isolation properties of the address, disks, firewall and
// VM. It returns the stable identities, not volatile provider fields.
func (e *restoreHostEnvironment) observeTarget(ctx context.Context) ([]byte, error) {
	ops := e.reader(ctx)
	for _, r := range e.target.Inventory {
		readback, err := restoreObserve(ops, e.base, r)
		if err != nil {
			return nil, errRestoreHost
		}
		if _, compute := restoreComputeKinds[r.Step]; compute && !e.target.computeProperties(r.Step, e.in, readback) {
			return nil, errRestoreHost
		}
	}
	return json.Marshal(e.target.Inventory)
}

func (e *restoreHostEnvironment) reader(ctx context.Context) restoreOperations {
	return restoreOperations{read: e.read.teardownReader(ctx)}
}

var _ hostStageEnvironment = (*restoreHostEnvironment)(nil)

// restoreRequestID returns a fresh random v4 UUID for one stage.
func restoreRequestID() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	return fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:]), nil
}

// newStage registers one stage's installer bound to this environment.
func (e *restoreHostEnvironment) newStage(kind string, installed *deploymentHostInstaller) (*deploymentHostInstaller, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failed || e.journals[kind] != nil {
		return nil, errRestoreHost
	}
	for _, existing := range e.stages {
		if existing == kind {
			return nil, errRestoreHost
		}
	}
	a := &deploymentHostInstaller{env: e, inputs: e.inputs}
	if installed != nil {
		a.host, a.pin = installed.host, installed.pin
	}
	id, err := restoreRequestID()
	if err != nil {
		return nil, err
	}
	a.requestID = id
	a.deadline = e.read.clock().UTC().Add(hostStageLifetime)
	if e.approval.ValidUntil().Before(a.deadline) {
		a.deadline = e.approval.ValidUntil()
	}
	e.stages[a] = kind
	return a, nil
}

// complete records one stage's verified result in its own journal.
func (e *restoreHostEnvironment) complete(kind string, a *deploymentHostInstaller, owner control.OwnershipEvidence, value any) error {
	if a.journal == nil || !a.journal.unchanged() || !owner.FreshAt(e.read.clock().UTC()) {
		return errRestoreHost
	}
	if err := a.journal.write("verified", value); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.journals[kind] = a.journal
	e.verified[kind] = bytes.Clone(a.journal.records["verified"].data)
	return nil
}

// restoreInstallHost installs the source deployment's reviewed host release
// on the verified target, exactly as the deployment installed its own host.
func (e *restoreHostEnvironment) restoreInstallHost(ctx context.Context, executable, archive, key []byte) (*deploymentHostInstaller, error) {
	a, err := e.newStage("restore-install", nil)
	if err != nil {
		return nil, err
	}
	review, err := provision.ReviewHostExecutor(ctx, executable, archive, key, e.inputs.Executor.BootstrapSHA256, e.inputs.Executor.ReleaseKeySHA256)
	if err != nil || review != e.inputs.Executor || e.inputs.Instance != e.vm.Name {
		e.poison()
		return nil, errRestoreHost
	}
	a.pin = BootstrapHostKeyTarget{Account: e.inputs.Account, Project: e.inputs.Project, Zone: e.inputs.Zone, Name: e.inputs.Instance, InstanceID: e.vm.ID, CreatedAt: e.vm.CreatedAt, Nonce: e.inputs.Nonce}
	grant, _ := json.Marshal(e.target.Inventory)
	owner, err := control.DuringRestoreHostStage(ctx, e.binding, e.approval, a.deadline, func(workCtx context.Context) error {
		return a.install(workCtx, executable, archive, key, grant)
	})
	if err != nil || a.outcome.Receipt == nil {
		e.poison()
		// A named installer refusal carries its stage.
		return nil, refusalError{errRestoreHost, refusalStage("install", err)}
	}
	return a, e.complete("restore-install", a, owner, struct {
		Schema       string
		Verification hosttransport.BootstrapVerification
		Ownership    json.RawMessage
	}{"RestoreHostInstallationVerifiedV1", a.verification, owner.JSON()})
}

// restorePrepareVolume formats and mounts the target's new blank data disk.
func (e *restoreHostEnvironment) restorePrepareVolume(ctx context.Context, installed *deploymentHostInstaller) (*deploymentHostVolume, error) {
	if !e.priorVerified("restore-install") {
		return nil, errRestoreHost
	}
	a, err := e.newStage("restore-volume", installed)
	if err != nil {
		return nil, err
	}
	s := &deploymentHostVolume{access: a, installation: bytes.Clone(e.verified["restore-install"])}
	s.prior = func() bool { return e.priorVerified("restore-install") }
	s.request = hosttransport.VolumeRequest{Schema: "HostVolumeRequestV1", OperationID: e.approval.Scope().OperationID, Project: e.inputs.Project, Zone: e.inputs.Zone, InstanceID: a.pin.InstanceID, DiskID: e.target.DataDisk.ID, DeviceName: e.inputs.DataDevice, SizeBytes: e.inputs.DataSizeGiB << 30, Stack: e.inputs.StackDirectory, MountPoint: e.inputs.DataMount, FilesystemUUID: a.requestID}
	if e.target.DataDisk.Name != e.inputs.DataDisk || e.target.DataDisk.ID == e.target.BootDisk.ID {
		e.poison()
		return nil, errRestoreHost
	}
	owner, err := control.DuringRestoreHostStage(ctx, e.binding, e.approval, a.deadline, s.prepare)
	if err != nil || s.outcome.Receipt == nil || s.verification.Schema != "HostVolumeVerifiedV1" || !s.prior() {
		e.poison()
		return nil, errRestoreHost
	}
	return s, e.complete("restore-volume", a, owner, struct {
		Schema       string
		Request      hosttransport.VolumeRequest
		Verification hosttransport.VolumeReceipt
		Ownership    json.RawMessage
	}{"RestoreHostVolumeVerifiedV1", s.request, s.verification, owner.JSON()})
}

// restoreStageRuntime transfers the locally reviewed pinned runtime tree.
func (e *restoreHostEnvironment) restoreStageRuntime(ctx context.Context, installed *deploymentHostInstaller, payload hosttransport.RuntimePayload) (*deploymentHostRuntime, error) {
	if payload == nil || payload.SHA256() != hostruntime.CatalogSHA256() || payload.Size() != hostruntime.TransferSize() || payload.Revalidate(ctx) != nil || !e.priorVerified("restore-install", "restore-volume") {
		return nil, errRestoreHost
	}
	a, err := e.newStage("restore-runtime", installed)
	if err != nil {
		return nil, err
	}
	s := &deploymentHostRuntime{access: a, volume: bytes.Clone(e.verified["restore-volume"]), payload: payload}
	defer func() { s.payload = nil }()
	s.prior = func() bool { return e.priorVerified("restore-install", "restore-volume") }
	s.request = hostoperation.RuntimeTransferRequest{Schema: "HostRuntimeTransferV1", OperationID: e.approval.Scope().OperationID, Project: e.inputs.Project, Zone: e.inputs.Zone, InstanceID: a.pin.InstanceID, BootDevice: e.inputs.Instance + "-boot", DataDevice: e.inputs.DataDevice, Stack: e.inputs.StackDirectory, BundleSHA256: e.inputs.Executor.BundleSHA256, CatalogSHA256: hostruntime.CatalogSHA256()}
	owner, err := control.DuringRestoreHostStage(ctx, e.binding, e.approval, a.deadline, s.stage)
	if err != nil || s.outcome.Receipt == nil || s.verification.Schema != "HostRuntimeVerifiedV1" || !s.prior() {
		e.poison()
		return nil, errRestoreHost
	}
	return s, e.complete("restore-runtime", a, owner, struct {
		Schema       string
		Request      hostoperation.RuntimeTransferRequest
		Verification hostoperation.RuntimeTransferReceipt
		Ownership    json.RawMessage
	}{"RestoreHostRuntimeVerifiedV1", s.request, s.verification, owner.JSON()})
}

// restoreEnrollHost binds a new controller key to the target in
// restore-rehearsal mode with the derived target manifest.
func (e *restoreHostEnvironment) restoreEnrollHost(ctx context.Context, installed *deploymentHostInstaller, volume *deploymentHostVolume, runtime *deploymentHostRuntime) (*deploymentHostEnrollment, error) {
	stages := []string{"restore-install", "restore-volume", "restore-runtime"}
	if volume == nil || runtime == nil || !e.priorVerified(stages...) {
		return nil, errRestoreHost
	}
	a, err := e.newStage("restore-enrollment", installed)
	if err != nil {
		return nil, err
	}
	s := &deploymentHostEnrollment{access: a, volume: bytes.Clone(e.verified["restore-volume"]), runtime: bytes.Clone(e.verified["restore-runtime"]), plan: e.plan.JSON(), filesystemUUID: volume.request.FilesystemUUID, runtimeDirectory: runtime.verification.SourceDirectory, mode: hostoperation.RestoreRehearsalMode}
	s.prior = func() bool { return e.priorVerified(stages...) }
	s.expires = e.read.clock().UTC().Add(30 * time.Minute).Truncate(time.Second)
	if e.approval.ValidUntil().Before(s.expires) {
		s.expires = e.approval.ValidUntil().Truncate(time.Second)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.poison()
		return nil, err
	}
	s.public = bytes.Clone(public)
	s.controllerKey = func() crypto.Signer { return private }
	owner, err := control.DuringRestoreHostStage(ctx, e.binding, e.approval, a.deadline, s.enroll)
	if err != nil || s.outcome.Receipt == nil || s.verification.Schema != "HostEnrollmentVerificationV1" || !s.prior() {
		s.controllerKey = nil
		e.poison()
		return nil, errRestoreHost
	}
	return s, e.complete("restore-enrollment", a, owner, struct {
		Schema       string
		Guest        hosttransport.GuestIdentity
		Verification hosttransport.EnrollmentVerification
		Ownership    json.RawMessage
	}{"RestoreHostEnrollmentVerifiedV1", s.guest, s.verification, owner.JSON()})
}

// restoreHostSession is the gate of the target's restore session: it admits
// the enrolled request and issues the copied-storage, base-restore and
// point-in-time permits from fresh observations of the target.
type restoreHostSession struct {
	storageStep int
	mu          sync.Mutex
	env         *restoreHostEnvironment
	access      *deploymentHostInstaller
	runner      []byte
	request     *hostoperation.Request
	preparation *hostoperation.PreparedInitializationReview
	issued      map[string][]byte
	verified    map[string][]byte
	base        *hostoperation.RestoreRehearsalReceipt
	until       time.Time
	failed      bool
}

func (s *restoreHostSession) current(evidence control.OwnershipEvidence) (time.Time, bool) {
	now := s.env.read.clock().UTC()
	until := s.until
	if approval := s.env.approval.ValidUntil(); approval.Before(until) {
		until = approval
	}
	return until, !s.failed && now.Before(until) && evidence.FreshAt(now) && s.env.priorVerified("restore-install", "restore-volume", "restore-runtime", "restore-enrollment")
}

func (s *restoreHostSession) RevalidateHostAdmission(ctx context.Context, prepared []byte, evidence control.OwnershipEvidence) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.current(evidence)
	if ctx == nil || ctx.Err() != nil || !ok {
		return time.Time{}, errRestoreHost
	}
	now := s.env.read.clock().UTC()
	input, err := hostoperation.ParseRunnerInput(s.runner, now)
	if err != nil || !input.RestoreRehearsal() {
		return time.Time{}, errRestoreHost
	}
	if s.preparation == nil {
		review, err := input.ReviewPreparedInitialization(prepared, now)
		if err != nil {
			return time.Time{}, errRestoreHost
		}
		s.preparation = &review
	}
	public, err := s.preparation.Revalidate(input, prepared, now)
	if err != nil || (s.request != nil && !sameHostRequest(*s.request, public.Request)) {
		return time.Time{}, errRestoreHost
	}
	if s.request == nil {
		request := public.Request
		s.request = &request
	}
	return until, nil
}

// storageProtection observes the copy bucket and the copied backup now; the
// digest binds what the host's PBM configuration will read.
func (s *restoreHostSession) storageProtection(ctx context.Context) (string, time.Time, error) {
	e := s.env
	observed := e.read.clock().UTC()
	ops := e.reader(ctx)
	var bucket provision.TeardownResource
	for _, r := range e.target.Inventory {
		if r.Step == "restore-bucket" {
			bucket = r
		}
	}
	readback, err := restoreObserve(ops, e.base, bucket)
	if err != nil {
		return "", time.Time{}, errRestoreHost
	}
	digest, err := s.recordCopyProtection(readback)
	if err != nil {
		return "", time.Time{}, err
	}
	return digest, observed, nil
}

type restoreCopyProtection struct {
	Schema string
	Bucket json.RawMessage
	Copied []RestoreObject
}

// Retain the exact digest preimage before issuing a storage permit. The
// temporary bucket is deleted after rehearsal; its observation cannot be
// reconstructed later from the permit's digest alone.
func (s *restoreHostSession) recordCopyProtection(bucket json.RawMessage) (string, error) {
	if s.access == nil || s.access.journal == nil || s.storageStep < 0 || s.storageStep >= len(hostoperation.PBMStorageSteps()) {
		return "", errRestoreHost
	}
	raw, err := json.Marshal(restoreCopyProtection{"RestoreCopyProtectionV1", bucket, s.env.target.Copied})
	if err != nil || s.access.journal.write("storage-"+hostoperation.PBMStorageSteps()[s.storageStep]+"-protection", json.RawMessage(raw)) != nil {
		return "", errRestoreHost
	}
	return backupHash(raw), nil
}

// Each restore storage step owns a distinct observation and permit record.
func (s *restoreHostSession) protectionKey(kind string) string {
	if kind != "storage" {
		return kind
	}
	steps := hostoperation.PBMStorageSteps()
	if s.storageStep < 0 || s.storageStep >= len(steps) {
		return "storage.complete"
	}
	return "storage." + steps[s.storageStep]
}

func (s *restoreHostSession) IssueHostProtection(ctx context.Context, kind string, request hostoperation.Request, claim, container string, evidence control.OwnershipEvidence, authorizedUntil time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	until, ok := s.current(evidence)
	// The permit stays within the window the caller observed (see
	// deploymentHostSession.IssueHostProtection).
	if authorizedUntil.Before(until) {
		until = authorizedUntil
	}
	ok = ok && s.env.read.clock().UTC().Before(until)
	if ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued[key]) != 0 {
		return nil, errRestoreHost
	}
	desired, err := host.RenderProvisionedPBMStorage(s.env.configuration)
	if err != nil {
		return nil, errRestoreHost
	}
	storage := hostoperation.PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: container, Project: request.Project, Zone: request.Zone, InstanceID: request.InstanceID, ManifestSHA256: request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ExpiresAt: request.ExpiresAt}
	bound := func(observed time.Time, lifetime time.Duration) time.Time {
		valid := observed.Add(lifetime)
		for _, limit := range []time.Time{until, request.ExpiresAt} {
			if limit.Before(valid) {
				valid = limit
			}
		}
		return valid
	}
	var document []byte
	switch kind {
	case "storage":
		steps := hostoperation.PBMStorageSteps()
		if s.storageStep < 0 || s.storageStep >= len(steps) {
			return nil, errRestoreHost
		}
		protection, observed, err := s.storageProtection(ctx)
		if err != nil {
			return nil, err
		}
		permit := hostoperation.PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Step: steps[s.storageStep], Protection: hostoperation.PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: storage, ProtectionSHA256: protection, ObservedAt: observed, ValidUntil: bound(observed, 5*time.Minute)}}
		if s.storageStep > 0 {
			priorKey := "storage." + steps[s.storageStep-1]
			var previousPermit hostoperation.PBMStorageStepProtectionPermit
			var previousReceipt hostoperation.PBMStorageStepReceipt
			if json.Unmarshal(s.issued[priorKey], &previousPermit) != nil || previousPermit.Protection.Request != storage || json.Unmarshal(s.verified[priorKey], &previousReceipt) != nil || observed.Before(previousReceipt.CompletedAt) {
				return nil, errRestoreHost
			}
			permit.PreviousReceiptSHA256 = backupHash(s.verified[priorKey])
		}
		document, err = json.Marshal(permit)
		if err != nil {
			return nil, errRestoreHost
		}
	case "restore-base", "restore-pitr":
		if len(s.verified["storage"]) == 0 || (kind == "restore-pitr" && s.base == nil) {
			return nil, errRestoreHost
		}
		observed := s.env.read.clock().UTC()
		permit := hostoperation.RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: storage, BackupName: s.env.review.Backup.Name, SourceMember: s.env.review.Source.Member, ObservedAt: observed, ValidUntil: bound(observed, hostoperation.RestorePermitLifetime(kind))}
		if kind == "restore-pitr" {
			oplog, err := restorePITRTarget(*s.base)
			if err != nil {
				return nil, err
			}
			permit.OplogSeconds = oplog
		}
		document, err = json.Marshal(permit)
		if err != nil {
			return nil, errRestoreHost
		}
	default:
		return nil, errRestoreHost
	}
	s.issued[key] = document
	return bytes.Clone(document), nil
}

// restorePITRTarget is one minute before the end of the copied oplog window,
// strictly after the base backup's last write.
func restorePITRTarget(base hostoperation.RestoreRehearsalReceipt) (uint32, error) {
	if base.Window == nil {
		return 0, errRestoreHost
	}
	last, end := base.Backup.LastWrite.Seconds, base.Window.End.Seconds
	target := end
	if end > 60 && end-60 > last {
		target = end - 60
	}
	if target <= last {
		return 0, errRestoreHost
	}
	return target, nil
}

func (s *restoreHostSession) RevalidateHostProtection(ctx context.Context, kind string, request hostoperation.Request, evidence control.OwnershipEvidence, document []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	if _, ok := s.current(evidence); ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued[key]) == 0 || !bytes.Equal(document, s.issued[key]) {
		return errRestoreHost
	}
	return nil
}

func (s *restoreHostSession) VerifyHostProtectionResult(ctx context.Context, kind string, request hostoperation.Request, evidence control.OwnershipEvidence, document, result []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.protectionKey(kind)
	if _, ok := s.current(evidence); ctx == nil || ctx.Err() != nil || !ok || s.request == nil || !sameHostRequest(*s.request, request) || len(s.issued[key]) == 0 || !bytes.Equal(document, s.issued[key]) || len(result) == 0 || len(s.verified[key]) != 0 {
		return errRestoreHost
	}
	if kind == "storage" {
		receipt, err := validateProviderStorageStep(s.storageStep, s.verified, document, result, s.env.read.clock().UTC())
		if err != nil {
			return errRestoreHost
		}
		if receipt.Step == "seal" {
			normalized, err := json.Marshal(receipt.Storage)
			if err != nil {
				return errRestoreHost
			}
			s.verified["storage"] = normalized
		}
		s.storageStep++
	}
	if kind == "restore-base" {
		var receipt hostoperation.RestoreRehearsalReceipt
		if json.Unmarshal(result, &receipt) != nil {
			return errRestoreHost
		}
		s.base = &receipt
	}
	s.verified[key] = bytes.Clone(result)
	return nil
}

var _ control.RestoreHostGate = (*restoreHostSession)(nil)

// Restore uses its separate approved restore access checks and has no deployment
// control-object grant. It never inherits the deployment preflight target.
func (e *restoreHostEnvironment) stageControlRead(*deploymentHostInstaller) (*hosttransport.ControlReadTarget, error) {
	return nil, nil
}
