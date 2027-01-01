// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errDiskGrowthSource = errors.New("disk growth requires the completed apply's unchanged original creation and volume records")
var growthOperationPattern = regexp.MustCompile(`^op-[0-9a-f]{16}$`)

// diskGrowthSource is historical evidence read from the original state
// directory. It does not recreate live ownership, provider observations or
// mutation authority. Execution must separately validate recovery, costs,
// permissions, prior growth, and the current numeric resource incarnations.
type diskGrowthSource struct {
	directory control.StateDirectory
	// filesMu guards files between read (which records each original file)
	// and unchanged (which the restart's request renewal calls while the
	// provider reads that call read are still running). It is a pointer so a
	// copied source (with its own cloned files) stays copyable.
	filesMu       *sync.Mutex
	files         map[string][]byte
	sealedRecords *diskGrowthRecordsSeal
	approval      control.DeploymentApproval
	plan          provision.Plan
	inputs        provision.HostBootstrapInputs
	number        string
	acquisition   string
	completion    DeploymentCompletion
	host          HostDiskTarget
	boot, data    HostDiskCapacity
	volume        hosttransport.VolumeRequest
	receipt       hosttransport.VolumeReceipt
	volumeHash    string
	instance      instanceSubmission
	diskEvidence  map[string][]byte
}

// read stores the exact original bytes, with canonical closed-schema decoding.
// A later read of the same file must match; no record can silently supersede it.
func (s *diskGrowthSource) read(name string, destination any) bool {
	raw, err := s.directory.ReadRecord(name, control.MaxEnvelopeBytes)
	if err != nil || decodeVersionJSON(raw, destination) != nil {
		return false
	}
	canonical, err := json.Marshal(destination)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false
	}
	defer s.lockFiles()()
	if previous, ok := s.files[name]; ok && !bytes.Equal(previous, raw) {
		return false
	}
	s.files[name] = bytes.Clone(raw)
	return true
}

// file returns one recorded original file's bytes under filesMu: provider
// reads that use this source may run at once (a VM maintenance provider check
// reads cost, recovery and the VM concurrently).
func (s *diskGrowthSource) file(name string) []byte {
	defer s.lockFiles()()
	return s.files[name]
}

// lockFiles holds filesMu (set by every production constructor) and returns
// its release.
func (s *diskGrowthSource) lockFiles() func() {
	if s.filesMu == nil {
		return func() {}
	}
	s.filesMu.Lock()
	return s.filesMu.Unlock
}

func (s *diskGrowthSource) unchanged() bool {
	if s == nil {
		return false
	}
	defer s.lockFiles()()
	if len(s.files) == 0 {
		return false
	}
	for name, before := range s.files {
		after, err := s.directory.ReadRecord(name, control.MaxEnvelopeBytes)
		if err != nil || !bytes.Equal(before, after) {
			return false
		}
	}
	return true
}

// historicalOwner checks the recorded owner at the recorded stage time. It
// intentionally returns no OwnershipEvidence or DeploymentOwnership handle.
func (s *diskGrowthSource) historicalOwner(raw []byte, at time.Time) bool {
	var e struct {
		Schema     string                             `json:"schema"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
		Record     json.RawMessage                    `json:"record"`
		ObservedAt time.Time                          `json:"observedAt"`
		ValidUntil time.Time                          `json:"validUntil"`
	}
	if !iamValidUTC(at) || decodeVersionJSON(raw, &e) != nil || !iamValidUTC(e.ObservedAt) || !iamValidUTC(e.ValidUntil) || !iamValidUTC(e.Descriptor.TimeCreated) || e.Schema != "EnvironmentOwnershipEvidenceV1" || !s.approval.ValidAt(at) || at.Before(e.ObservedAt) || !at.Before(e.ValidUntil) || e.ValidUntil.After(s.approval.ValidUntil()) {
		return false
	}
	canonical, err := json.Marshal(e)
	r, parseErr := control.ParseLockRecordV2(e.Record)
	scope := s.approval.Scope()
	var lineage struct {
		PlanID          string `json:"planId"`
		PlanBytesSHA256 string `json:"planBytesSha256"`
		StepsSHA256     string `json:"stepsSha256"`
	}
	if json.Unmarshal(s.approval.JSON(), &lineage) != nil || r.PlanID != lineage.PlanID || r.PlanV1Hash != lineage.PlanBytesSHA256 || r.ContractHash != lineage.StepsSHA256 || r.EnvelopeBindingSHA256 != scope.EnvelopeSHA256 {
		return false
	}
	if err != nil || !bytes.Equal(canonical, raw) || parseErr != nil || r.State != "held" || r.WorkflowID != s.approval.WorkflowID() || r.OperationID != scope.OperationID || r.Project != scope.Project || r.Environment != scope.Environment || r.EnvelopeSHA256 != scope.EnvelopeSHA256 || r.PlanDocumentSHA256 != scope.PlanSHA256 || r.Holder == nil || r.Holder.Account != scope.Account || r.AcquisitionID == "" || r.HeartbeatAt == nil || r.LeaseUntil == nil || r.AuthorizationValidUntil == nil {
		return false
	}
	if !r.HeartbeatAt.Equal(e.ObservedAt) || e.ValidUntil.After(*r.LeaseUntil) || e.ValidUntil.After(*r.AuthorizationValidUntil) || !r.AuthorizationValidUntil.Equal(s.approval.ValidUntil()) || e.Descriptor.Generation == 0 || e.Descriptor.Size != int64(len(e.Record)) || e.Descriptor.CRC32C != crc32.Checksum(e.Record, crc32.MakeTable(crc32.Castagnoli)) || e.Descriptor.TimeCreated.Before(e.ObservedAt) || e.Descriptor.TimeCreated.After(at) {
		return false
	}
	// Concurrent provider reads of one source reach this together.
	defer s.lockFiles()()
	if s.acquisition != "" && s.acquisition != r.AcquisitionID {
		return false
	}
	s.acquisition = r.AcquisitionID
	return true
}

func readDiskGrowthSource(directory control.StateDirectory, operation string, now time.Time) (*diskGrowthSource, error) {
	stage := "original approval"
	fail := func() (*diskGrowthSource, error) { return nil, fmt.Errorf("%w: %s", errDiskGrowthSource, stage) }
	if !growthOperationPattern.MatchString(operation) || !iamValidUTC(now) {
		return fail()
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	s := &diskGrowthSource{directory: directory, filesMu: &sync.Mutex{}, files: map[string][]byte{}, diskEvidence: map[string][]byte{}}
	name := "deployment-approval-" + operation + ".json"
	raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
	if err != nil {
		return fail()
	}
	s.approval, err = control.ParseDeploymentApproval(raw)
	if err != nil || s.approval.WorkflowID() != domain.ProvisioningWorkflowID || s.approval.Scope().OperationID != operation {
		return fail()
	}
	s.files[name] = bytes.Clone(raw)
	stage = "original host plan"
	s.plan, err = provision.Parse(s.approval.PlanJSON())
	if err != nil {
		return fail()
	}
	s.inputs, err = s.plan.HostBootstrap(approvedAt(s.approval))
	if err != nil {
		return fail()
	}
	s.number, err = s.approval.ReviewedProjectNumber()
	stage = "original deployment completion"
	if err != nil || !s.read("deployment-storage-admission-"+operation+".deployment-terminal-result.json", &s.completion) {
		return fail()
	}
	c := s.completion
	if c.Schema != "DeploymentCompletionV1" || c.OperationID != operation || !s.approval.ValidAt(c.CompletedAt) || c.CompletedAt.After(now) || !storageSHA256Pattern.MatchString(c.ReleasedSHA256) || !storageSHA256Pattern.MatchString(c.SessionSHA256) || c.Released.Generation == 0 || c.Released.Size <= 0 || c.Released.TimeCreated.Before(approvedAt(s.approval)) || c.Released.TimeCreated.After(c.CompletedAt) {
		return fail()
	}
	var terminalIntent struct {
		Schema, OperationID, SessionSHA256 string
		Dependencies                       json.RawMessage
		RecordedAt                         time.Time
	}
	var session struct {
		Schema   string
		Progress control.DeploymentHostSessionProgress
		Verified map[string][]byte
	}
	sessionName := "deployment-host-session-" + operation + ".outcome.json"
	stage = "original terminal intent and host session"
	if !s.read("deployment-storage-admission-"+operation+".deployment-terminal-intent.json", &terminalIntent) || terminalIntent.Schema != "DeploymentTerminalIntentV1" || terminalIntent.OperationID != operation || terminalIntent.SessionSHA256 != c.SessionSHA256 || !bytes.Equal(terminalIntent.Dependencies, c.Dependencies) || terminalIntent.RecordedAt.After(c.CompletedAt) || !s.approval.ValidAt(terminalIntent.RecordedAt) || !s.read(sessionName, &session) || backupHash(s.file(sessionName)) != c.SessionSHA256 || session.Schema != "DeploymentHostSessionOutcomeV1" || session.Progress.HasFailureDiagnostic() || !session.Progress.AdmissionDispatched || !session.Progress.ClaimRecorded || !session.Progress.Initialized || !session.Progress.ProtectionReady || !session.Progress.PITRBytesRecorded || !session.Progress.Activated || !slices.Contains([]int{len(hostoperation.ProtectionKinds()), len(hostoperation.RecoveryKinds())}, session.Progress.ProtectionCompleted) {
		return fail()
	}
	s.host = HostDiskTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.inputs.Zone}
	for i, kind := range []string{"boot-disk", "data-disk"} {
		stage = kind + " original creation"
		identity, capacity, err := s.disk(kind)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, kind)
		}
		if i == 0 {
			s.host.Boot, s.boot = HostDiskIdentity{identity, identity.Name}, capacity
		} else {
			s.host.Data, s.data = HostDiskIdentity{identity, s.inputs.DataDevice}, capacity
		}
	}
	stage = "original VM creation and attachment"
	if err := s.readInstance(); err != nil {
		return nil, err
	}
	if !validHostDiskTarget(s.host, c.CompletedAt) {
		return fail()
	}
	stage = "original volume and unchanged records"
	if !s.readVolume() || !s.unchanged() {
		return fail()
	}
	return s, nil
}

type growthCreationResult struct {
	Schema, RequestID  string
	Response           []byte
	TransportSucceeded bool
	ReceivedAt         time.Time
}

type growthCreationVerified struct {
	Schema, RequestID string
	Proof             json.RawMessage
	Ownership         json.RawMessage
}

type growthVerificationAttempt struct {
	Schema, RequestID string
	Evidence          []byte
	Succeeded         bool
	ObservedAt        time.Time
}

type growthDiskIntent struct {
	Schema            string
	Scope             control.DeploymentOwnershipScope
	Request           provision.DiskCreationRequest
	RequestID         string
	DispatchedAt      time.Time
	AuthorizedUntil   time.Time
	Ownership         json.RawMessage
	PredecessorSHA256 string `json:",omitempty"`
}

func canonicalGrowthRecord(raw []byte, destination any) bool {
	if decodeVersionJSON(raw, destination) != nil {
		return false
	}
	encoded, err := json.Marshal(destination)
	return err == nil && bytes.Equal(encoded, raw)
}

func sameGrowthRecord(a, b any) bool {
	x, xerr := json.Marshal(a)
	y, yerr := json.Marshal(b)
	return xerr == nil && yerr == nil && bytes.Equal(x, y)
}

// historicalOperation restores only the absent error field introduced by the
// journal writer's canonical struct encoding. Live provider parsers continue
// to reject explicit nulls. Unknown fields and noncanonical stored bytes fail.
func historicalOperation(raw []byte, wire any) ([]byte, error) {
	if decodeVersionJSON(raw, wire) != nil {
		return nil, errDiskGrowthSource
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errDiskGrowthSource
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || !bytes.Equal(fields["error"], []byte("null")) {
		return nil, errDiskGrowthSource
	}
	delete(fields, "error")
	return json.Marshal(fields)
}

func (s *diskGrowthSource) historicalVerificationOwner(raw []byte, observed time.Time) bool {
	var owner struct {
		ObservedAt time.Time                          `json:"observedAt"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
	}
	if json.Unmarshal(raw, &owner) != nil {
		return false
	}
	// During-work can renew again after the callback's final provider read.
	// Validate that returned owner at its own time, without rewriting the read.
	at := observed
	if owner.ObservedAt.After(at) {
		at = owner.ObservedAt
	}
	if owner.Descriptor.TimeCreated.After(at) {
		at = owner.Descriptor.TimeCreated
	}
	return !at.After(s.completion.CompletedAt) && s.historicalOwner(raw, at)
}

// adminFirewallEvidence rebuilds the creation evidence the boot disk named as
// its predecessor from the four unchanged admin firewall records, encoded as
// the deployment's network resource step encodes it. Live attempt 156: before
// this, every real deployment failed growth and VM review because the reader
// required an empty boot-disk predecessor.
func (s *diskGrowthSource) adminFirewallEvidence() []byte {
	scope := s.approval.Scope()
	prefix := "deployment-admin-firewall-" + scope.OperationID + "-admin-firewall."
	records := make([]json.RawMessage, 0, 4)
	for _, suffix := range []string{"intent", "result", "verification", "verified"} {
		var record json.RawMessage
		if !s.read(prefix+suffix+".json", &record) {
			return nil
		}
		records = append(records, record)
	}
	raw, err := json.Marshal(struct {
		Schema  string
		Scope   control.DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentAdminFirewallCreationEvidenceV1", scope, records})
	if err != nil {
		return nil
	}
	return raw
}

func (s *diskGrowthSource) disk(kind string) (ComputeIdentity, HostDiskCapacity, error) {
	stage := "original journal encoding"
	fail := func() (ComputeIdentity, HostDiskCapacity, error) {
		return ComputeIdentity{}, HostDiskCapacity{}, fmt.Errorf("%w: %s", errDiskGrowthSource, stage)
	}
	prefix := "deployment-disk-" + s.approval.Scope().OperationID + "-" + kind
	var intent growthDiskIntent
	var result growthCreationResult
	var verified growthCreationVerified
	var verification growthVerificationAttempt
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &verification) || !s.read(prefix+".verified.json", &verified) {
		return fail()
	}
	stage = "original verification ownership"
	if verification.Schema != "DeploymentDiskVerificationAttemptV1" || verification.RequestID != intent.RequestID || !verification.Succeeded || !bytes.Equal(verification.Evidence, verified.Proof) || verification.ObservedAt.After(s.completion.CompletedAt) || !s.historicalOwner(verified.Ownership, verification.ObservedAt) {
		return fail()
	}
	// Creation chains each disk to its predecessor (control.createDeploymentDisk):
	// the boot disk to the original admin firewall, the data disk to the boot disk.
	stage = "original disk predecessor"
	predecessor := s.diskEvidence["boot-disk"]
	if kind == "boot-disk" {
		predecessor = s.adminFirewallEvidence()
	}
	if len(predecessor) == 0 || intent.PredecessorSHA256 != backupHash(predecessor) {
		return fail()
	}
	stage = "original dispatch and plan"
	want, err := s.plan.DiskRequest(kind, intent.DispatchedAt)
	if err != nil || !sameGrowthRecord(want, intent.Request) || intent.Schema != "DeploymentDiskIntentV1" || intent.Scope != s.approval.Scope() || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || result.Schema != "DeploymentDiskResultV1" || !result.TransportSucceeded || result.RequestID != intent.RequestID || verified.RequestID != intent.RequestID || verified.Schema != "DeploymentDiskVerifiedV1" {
		return fail()
	}
	target := sdkDiskInsertTarget{s.inputs.Account, s.inputs.Project, s.inputs.Zone, intent.RequestID, intent.Request.Body}
	stage = "original submitted operation"
	submitted, err := parseDiskSubmission(result.Response, target, intent.DispatchedAt, result.ReceivedAt)
	if err != nil {
		return fail()
	}
	var proof struct {
		Schema                        string
		RequestID                     string
		Operation, Disk, Dependencies json.RawMessage
		ObservedAt                    time.Time
	}
	var observed struct {
		Schema, Binding        string
		Disk                   json.RawMessage
		ObservedAt, ValidUntil time.Time
	}
	var disk provisionedDiskWire
	stage = "original disk observation"
	if !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentDiskVerifiedV1" || proof.RequestID != intent.RequestID || proof.ObservedAt.Before(result.ReceivedAt) || proof.ObservedAt.After(verification.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) || !canonicalGrowthRecord(proof.Disk, &observed) || observed.Schema != "ProvisionedDiskObservationV1" || proof.ObservedAt.Before(observed.ObservedAt) || !proof.ObservedAt.Before(observed.ValidUntil) || decodeNetworkProviderJSON(observed.Disk, &disk) != nil {
		return fail()
	}
	created, err := time.Parse(time.RFC3339Nano, disk.Created)
	stage = "original disk creation timestamp"
	identity := ComputeIdentity{Name: disk.Name, ID: disk.ID, CreatedAt: created.UTC()}
	if err != nil {
		return fail()
	}
	// The deployment bound the disk with the provider's own timestamp offset
	// (disk_submission.go); Compute reports Pacific time, so the UTC identity
	// above never reproduces that binding (live attempt 156).
	bound := ComputeIdentity{Name: disk.Name, ID: disk.ID, CreatedAt: created}
	attempt, err := submitted.readbackAttempt(intent.Request, bound, proof.ObservedAt)
	stage = "original disk request binding"
	if err != nil {
		return fail()
	}
	binding, body, err := provisionedDiskInputs(s.inputs.Account, intent.Request, bound, proof.ObservedAt)
	if err != nil || binding != observed.Binding {
		return fail()
	}
	if canonical, err := matchProvisionedDisk(observed.Disk, intent.Request, bound, body); err != nil || !bytes.Equal(canonical, observed.Disk) {
		return fail()
	}
	stage = "original completed operation"
	operation, err := historicalOperation(proof.Operation, &diskInsertionWire{})
	if err != nil {
		return fail()
	}
	if _, err := parseDiskInsertion(operation, attempt, proof.ObservedAt); err != nil {
		return fail()
	}
	var initial diskSubmissionWire
	var completed diskInsertionWire
	if json.Unmarshal(result.Response, &initial) != nil || json.Unmarshal(proof.Operation, &completed) != nil || !initial.InsertTime.Equal(completed.InsertTime) || (!initial.EndTime.IsZero() && !initial.EndTime.Equal(completed.EndTime)) {
		return fail()
	}
	size, err := strconv.ParseInt(body.SizeGb, 10, 64)
	if err != nil {
		return fail()
	}
	typePrefix := "projects/" + s.inputs.Project + "/zones/" + s.inputs.Zone + "/diskTypes/"
	var records []json.RawMessage
	for _, suffix := range []string{"intent", "result", "verification", "verified"} {
		records = append(records, s.file(prefix+"."+suffix+".json"))
	}
	s.diskEvidence[kind], err = json.Marshal(struct {
		Schema  string
		Scope   control.DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentDiskCreationEvidenceV1", s.approval.Scope(), records})
	if err != nil {
		return fail()
	}
	return identity, HostDiskCapacity{size, body.Type[len(typePrefix):]}, nil
}

type growthInstanceIntent struct {
	Schema              string
	Scope               control.DeploymentOwnershipScope
	Request             provision.NetworkCreationRequest
	RequestID           string
	DispatchedAt        time.Time
	AuthorizedUntil     time.Time
	Ownership           json.RawMessage
	Preparation         []byte
	ParentCreation      json.RawMessage
	PriorCreationSHA256 string `json:",omitempty"`
	DiskCreationSHA256  string `json:",omitempty"`
}

func (s *diskGrowthSource) readInstance() error {
	fail := func(stage string) error { return fmt.Errorf("%w: original VM %s", errDiskGrowthSource, stage) }
	prefix := "deployment-instance-" + s.approval.Scope().OperationID + "-instance"
	var intent growthInstanceIntent
	var result growthCreationResult
	var verified growthCreationVerified
	var verification growthVerificationAttempt
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &verification) || !s.read(prefix+".verified.json", &verified) {
		return fail("journal encoding")
	}
	if verification.Schema != "DeploymentInstanceVerificationAttemptV1" || verification.RequestID != intent.RequestID || !verification.Succeeded || !bytes.Equal(verification.Evidence, verified.Proof) || verification.ObservedAt.After(s.completion.CompletedAt) || !s.historicalOwner(verified.Ownership, verification.ObservedAt) || len(s.diskEvidence["data-disk"]) == 0 || intent.DiskCreationSHA256 != backupHash(s.diskEvidence["data-disk"]) {
		return fail("verification ownership and disks")
	}
	want, err := s.plan.InstanceRequest(intent.DispatchedAt)
	if err != nil || !sameGrowthRecord(want.ResourceRequest(), intent.Request) || intent.Schema != "DeploymentInstanceIntentV1" || intent.Scope != s.approval.Scope() || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || result.Schema != "DeploymentInstanceResultV1" || !result.TransportSucceeded || result.RequestID != intent.RequestID || verified.RequestID != intent.RequestID || verified.Schema != "DeploymentInstanceVerifiedV1" {
		return fail("dispatch and plan")
	}
	var prepared struct {
		Schema                                  string
		Target                                  sdkInstanceInsertTarget
		Dependencies, Permissions, BootMetadata json.RawMessage
		ValidUntil                              time.Time
	}
	if !canonicalGrowthRecord(intent.Preparation, &prepared) || prepared.Schema != "DeploymentInstancePreparationV1" || !prepared.Target.valid() || prepared.Target.Account != s.inputs.Account || prepared.Target.Project != s.inputs.Project || prepared.Target.Zone != s.inputs.Zone || prepared.Target.RequestID != intent.RequestID || !bytes.Equal(prepared.Target.Body, intent.Request.Body) || prepared.Target.BootDiskID != s.host.Boot.ID || prepared.Target.DataDiskID != s.host.Data.ID || !intent.DispatchedAt.Before(prepared.ValidUntil) {
		return fail("preparation")
	}
	s.instance, err = parseInstanceSubmission(result.Response, prepared.Target, intent.DispatchedAt, result.ReceivedAt)
	if err != nil {
		return fail("submission")
	}
	var proof struct {
		Schema                            string
		RequestID                         string
		Operation, Instance, Dependencies json.RawMessage
		ObservedAt                        time.Time
	}
	if !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentInstanceVerifiedV1" || proof.RequestID != intent.RequestID || proof.ObservedAt.Before(result.ReceivedAt) || proof.ObservedAt.After(verification.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) {
		return fail("observation")
	}
	var instance instanceReadbackWire
	if decodeVersionJSON(proof.Instance, &instance) != nil {
		return fail("stored observation encoding")
	}
	stored, err := json.Marshal(instance)
	if err != nil || !bytes.Equal(stored, proof.Instance) {
		return fail("stored observation canonical form")
	}
	// These four optional fields are null in the exact journal encoding when
	// absent from the verified provider response. No other value is normalized.
	for _, field := range []*json.RawMessage{&instance.Scheduling.MaxRunDuration, &instance.Scheduling.TerminationTime, &instance.Scheduling.InstanceTerminationAction, &instance.ResourceStatus.Scheduling.TerminationTimestamp} {
		if !bytes.Equal(*field, []byte("null")) {
			return fail("stored optional fields")
		}
		*field = nil
	}
	canonical, identity, err := matchInstanceReadbackWire(instance, s.instance, proof.ObservedAt)
	if err != nil || identity.CreatedAt.Before(s.host.Boot.CreatedAt) || identity.CreatedAt.Before(s.host.Data.CreatedAt) {
		return fail("identity and attachment")
	}
	operation, err := historicalOperation(proof.Operation, &instanceSubmissionWire{})
	if err != nil {
		return fail("stored operation encoding")
	}
	if _, err := matchCompletedInstanceOperation(operation, s.instance, identity, proof.ObservedAt); err != nil {
		return fail("completed operation")
	}
	var closure struct{ Instance, Dependencies json.RawMessage }
	if !canonicalGrowthRecord(s.completion.Dependencies, &closure) || !bytes.Equal(closure.Instance, canonical) {
		return fail("terminal attachment")
	}
	// The checks above use the provider-offset identity the deployment bound;
	// the host target is held in UTC like the disks, so reviews, journals and
	// exact comparisons agree (live attempt 156).
	identity.CreatedAt = identity.CreatedAt.UTC()
	s.host.Instance = identity
	return nil
}

func (s *diskGrowthSource) readVolume() bool {
	prefix := "deployment-host-volume-" + s.approval.Scope().OperationID
	var verified struct {
		Schema       string
		Request      hosttransport.VolumeRequest
		Verification hosttransport.VolumeReceipt
		Ownership    json.RawMessage
	}
	var review hosttransport.VolumeReview
	var outcome hosttransport.VolumeOutcome
	var readback struct {
		Verification hosttransport.VolumeReceipt
		Succeeded    bool
	}
	var intent struct {
		Schema, InstallationSHA256 string
		Request                    hosttransport.VolumeRequest
		Deadline                   time.Time
	}
	var installation json.RawMessage
	installationName := "deployment-host-install-" + s.approval.Scope().OperationID + ".verified.json"
	if !s.read(prefix+".intent.json", &intent) || !s.read(installationName, &installation) || !s.read(prefix+".verified.json", &verified) || !s.read(prefix+".dispatch.json", &review) || !s.read(prefix+".receipt.json", &s.receipt) || !s.read(prefix+".outcome.json", &outcome) || !s.read(prefix+".readback.json", &readback) {
		return false
	}
	r := verified.Request
	planned := r
	planned.ExpiresAt = time.Time{}
	if intent.Schema != "DeploymentHostVolumeIntentV1" || intent.Request != planned || intent.InstallationSHA256 != backupHash(installation) || r.ExpiresAt.After(intent.Deadline) || intent.Deadline.After(s.approval.ValidUntil()) || verified.Schema != "DeploymentHostVolumeVerifiedV1" || review.Request != r || !storageSHA256Pattern.MatchString(review.ProgramSHA256) || !outcome.DispatchAttempted || outcome.Receipt == nil || *outcome.Receipt != s.receipt || !readback.Succeeded || readback.Verification != verified.Verification || !s.approval.ValidAt(r.ExpiresAt.Add(-time.Nanosecond)) {
		return false
	}
	if r.Schema != "HostVolumeRequestV1" || r.OperationID != s.approval.Scope().OperationID || r.Project != s.inputs.Project || r.Zone != s.inputs.Zone || r.InstanceID != s.host.Instance.ID || r.DiskID != s.host.Data.ID || r.DeviceName != s.inputs.DataDevice || r.SizeBytes != s.data.SizeGiB<<30 || r.Stack != s.inputs.StackDirectory || r.MountPoint != s.inputs.DataMount {
		return false
	}
	// Reuse the transport's closed historical request/receipt validation. This
	// is only a structural check; it cannot dispatch or refresh the old grant.
	if !hosttransport.ValidHistoricalVolume(r, s.receipt, verified.Verification) {
		return false
	}
	var owner struct {
		ObservedAt time.Time                          `json:"observedAt"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
	}
	if json.Unmarshal(verified.Ownership, &owner) != nil || owner.ObservedAt.Before(s.host.Instance.CreatedAt) || owner.ObservedAt.After(s.completion.CompletedAt) || !owner.ObservedAt.Before(r.ExpiresAt) || !owner.Descriptor.TimeCreated.Before(r.ExpiresAt) || !s.historicalVerificationOwner(verified.Ownership, owner.ObservedAt) {
		return false
	}
	s.volume, s.volumeHash = r, backupHash(s.file(prefix+".verified.json"))
	return true
}

// sameInstanceIdentity compares a live instance readback, which carries
// Compute's Pacific offset, with the UTC original host target: the same
// instant, not the same time-zone representation (live attempt 156: the OS
// Login check refused the original VM after the host target became UTC).
func sameInstanceIdentity(live, original ComputeIdentity) bool {
	return live.Name == original.Name && live.ID == original.ID && live.CreatedAt.Equal(original.CreatedAt)
}
