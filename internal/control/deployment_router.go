// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Shared journal controller for closed networking and keyless identity steps.
// Prepare must bind the pre-generated UUID, exact reviewed body, original parent
// receipts, live preparation and cleanup custody to the approved scope. Return
// exact self-contained evidence and its earliest fixed expiry. Ownership alone
// never grants approval. Insert/Verify must validate that same evidence and UUID;
// the preparation includes both original subnets and the parent route baseline.
type deploymentNetworkResourceProvider interface {
	PrepareDeploymentResource(context.Context, DeploymentOwnershipScope, provision.NetworkCreationRequest, string, OwnershipEvidence, DeploymentPrivateNetworkEvidence) ([]byte, time.Time, error)
	InsertDeploymentResource(context.Context, provision.NetworkCreationRequest, string, []byte) ([]byte, error)
	VerifyDeploymentResource(context.Context, provision.NetworkCreationRequest, string, []byte, []byte, time.Time, time.Time) ([]byte, error)
}

type deploymentNetworkResourceStep struct {
	mu             sync.Mutex
	owner          *DeploymentOwnership
	parent         DeploymentPrivateNetworkEvidence
	parentEvidence DeploymentPrivateNetworkEvidence
	parentJSON     []byte
	prior          *deploymentNetworkResourceStep
	priorJSON      []byte
	diskPrior      DeploymentDiskEvidence
	diskJSON       []byte
	schema         string
	scope          DeploymentOwnershipScope
	request        provision.NetworkCreationRequest
	provider       deploymentNetworkResourceProvider
	directory      StateDirectory
	identity       os.FileInfo
	clock          func() time.Time
	consumed       bool
	records        map[string]deploymentAdmissionFile
}

func newDeploymentNetworkResourceStep(owner *DeploymentOwnership, parent DeploymentPrivateNetworkEvidence, prior *deploymentNetworkResourceStep, request provision.NetworkCreationRequest, directory StateDirectory, provider deploymentNetworkResourceProvider, clock func() time.Time, disks ...DeploymentDiskEvidence) (*deploymentNetworkResourceStep, error) {
	fail := func() (*deploymentNetworkResourceStep, error) {
		return nil, invalidBootstrapRecord("deployment network resource admission")
	}
	// Capture each original handle once per check. Re-reading and serializing
	// the same nested journal tree adds no new authority or provider evidence.
	parentJSON := parent.JSON()
	priorJSON := prior.JSON()
	schema := ""
	var disk DeploymentDiskEvidence
	if request.ResourceID != "instance" && (request.Zone != "" || len(disks) != 0) {
		return fail()
	}
	switch request.ResourceID {
	case "bootstrap-object":
		// The pinned ctrldb-bootstrap executable for the VM's first-boot
		// announcement, uploaded create-only to the control bucket after the
		// original VM and before the host read grant that lets the VM fetch it.
		if prior == nil || prior.schema != "DeploymentInstance" || prior.owner != owner || len(priorJSON) == 0 || !bytes.Equal(prior.parentJSON, parentJSON) || request.Collection != "objects" || request.Region != "" || !slices.Equal(request.DependsOn, []string{"instance"}) || len(request.IndirectResources) != 0 {
			return fail()
		}
		schema = "DeploymentBootstrapObject"
	case "host-read-role", "host-read-binding":
		wantPrior, collection := "DeploymentBootstrapObject", "roles"
		deps := []string{"bootstrap-object", "instance", "host-identity"}
		indirect := []string{"Google-managed deleted-role metadata"}
		if request.ResourceID == "host-read-binding" {
			wantPrior, collection = "DeploymentHostReadRole", "projectIamPolicy"
			deps = []string{"host-read-role", "instance", "boot-disk", "data-disk", "host-identity"}
			indirect = nil
		}
		if prior == nil || prior.schema != wantPrior || prior.owner != owner || len(priorJSON) == 0 || !bytes.Equal(prior.parentJSON, parentJSON) || request.Collection != collection || request.Region != "" || !slices.Equal(request.DependsOn, deps) || !slices.Equal(request.IndirectResources, indirect) {
			return fail()
		}
		schema = "DeploymentHostReadRole"
		if request.ResourceID == "host-read-binding" {
			schema = "DeploymentHostReadBinding"
		}

	case "instance":
		if len(disks) != 1 || disks[0].step == nil {
			return fail()
		}
		disk = disks[0]
		if request.Collection != "instances" || request.Zone == "" || request.Region != "" || !slices.Equal(request.DependsOn, []string{"boot-disk", "data-disk", "network", "subnet", "address", "host-identity", "admin-firewall"}) || len(request.IndirectResources) != 0 || prior == nil || prior.schema != "DeploymentAdminFirewall" || prior.owner != owner || !bytes.Equal(prior.parentJSON, parentJSON) || len(priorJSON) == 0 || disk.step.owner != owner || disk.step.firewall != prior || disk.step.request.ResourceID != "data-disk" || len(disk.JSON()) == 0 || !provision.ValidateInstanceTransportBody(request.Project, request.Zone, request.Body) {
			return fail()
		}
		schema = "DeploymentInstance"

	case "router":
		if request.Collection != "routers" || len(request.DependsOn) != 3 || request.DependsOn[0] != "network" || request.DependsOn[1] != "subnet" || request.DependsOn[2] != "restore-subnet" || len(request.IndirectResources) != 2 || request.IndirectResources[0] != "nat" || request.IndirectResources[1] != "provider-allocated NAT external addresses" || prior != nil {
			return fail()
		}
		schema = "DeploymentRouter"
	case "address":
		if request.Collection != "addresses" || len(request.DependsOn) != 1 || request.DependsOn[0] != "subnet" || len(request.IndirectResources) != 0 || prior == nil || prior.schema != "DeploymentRouter" || prior.owner != owner || !bytes.Equal(prior.parentJSON, parentJSON) || len(priorJSON) == 0 {
			return fail()
		}
		schema = "DeploymentAddress"
	case "admin-firewall":
		if request.Collection != "firewalls" || request.Region != "" || len(request.DependsOn) != 2 || request.DependsOn[0] != "network" || request.DependsOn[1] != "host-identity" || len(request.IndirectResources) != 0 || prior == nil || prior.schema != "DeploymentTransferIdentity" || prior.owner != owner || !bytes.Equal(prior.parentJSON, parentJSON) || len(priorJSON) == 0 {
			return fail()
		}
		schema = "DeploymentAdminFirewall"
	case "host-identity", "transfer-identity":
		expected := "DeploymentAddress"
		schema = "DeploymentHostIdentity"
		if request.ResourceID == "transfer-identity" {
			expected, schema = "DeploymentHostIdentity", "DeploymentTransferIdentity"
		}
		if request.Collection != "serviceAccounts" || request.Region != "" || len(request.DependsOn) != 0 || len(request.IndirectResources) != 2 || request.IndirectResources[0] != "Google-managed service-account keys" || request.IndirectResources[1] != "deleted-identity recovery metadata" || prior == nil || prior.schema != expected || prior.owner != owner || !bytes.Equal(prior.parentJSON, parentJSON) || len(priorJSON) == 0 {
			return fail()
		}
	case "escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding":
		var ok bool
		schema, ok = validEscrowStep(request, prior, priorJSON, parentJSON, owner)
		if !ok {
			return fail()
		}
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup", "dr-backup", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding", "backup-deny", "dr-backup-deny":
		var ok bool
		schema, ok = validBackupStorageStep(request, prior, priorJSON, parentJSON, owner)
		if !ok {
			return fail()
		}
	case "host-metrics-role", "host-metrics-binding":
		var ok bool
		schema, ok = validHostMetricsStep(request, prior, priorJSON, parentJSON, owner)
		if !ok {
			return fail()
		}
	default:
		if !strings.HasPrefix(request.ResourceID, "access-") {
			return fail()
		}
		var ok bool
		schema, ok = validEscrowStep(request, prior, priorJSON, parentJSON, owner)
		if !ok {
			return fail()
		}
	}
	limit := 16 << 10
	if request.ResourceID == "instance" {
		limit = 64 << 10
	}
	if owner == nil || provider == nil || clock == nil || ((request.ResourceID == "router" || request.ResourceID == "address") && request.Region == "") || len(request.Body) == 0 || len(request.Body) > limit || !json.Valid(request.Body) {
		return fail()
	}

	owner.mu.Lock()
	scope, lost := owner.scope, owner.lost
	owner.mu.Unlock()
	if lost || request.Project != scope.Project {
		return fail()
	}
	parentEvidence := parent
	if parent.owner != owner || len(parentJSON) == 0 {
		return fail()
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return fail()
	}
	identity, err := os.Lstat(directory.path)
	if err != nil {
		return fail()
	}
	request = detachNetworkRequest(request)
	return &deploymentNetworkResourceStep{diskPrior: disk, diskJSON: disk.JSON(), owner: owner, parent: parent, prior: prior, priorJSON: bytes.Clone(priorJSON), schema: schema, parentEvidence: parentEvidence, parentJSON: bytes.Clone(parentJSON), scope: scope, request: request, provider: provider, directory: directory, identity: identity, clock: clock, records: map[string]deploymentAdmissionFile{}}, nil
}
func (s *deploymentNetworkResourceStep) checkDirectory() error {
	return s.checkDirectoryRead(newDeploymentCustodyRead())
}

func (s *deploymentNetworkResourceStep) checkDirectoryRead(read *deploymentCustodyRead) error {
	if s.diskPrior.step != nil {
		current := read.disk(s.diskPrior.step)
		if len(current) == 0 || !bytes.Equal(current, s.diskJSON) {
			return invalidBootstrapRecord("original VM disk custody changed")
		}
	}

	if s.prior != nil {
		prior := read.resource(s.prior)
		if len(prior) == 0 || !bytes.Equal(prior, s.priorJSON) {
			return invalidBootstrapRecord("original resource custody changed")
		}
	}
	parent := read.privateNetwork(s.parent)
	if s.parent.owner != s.owner || len(parent) == 0 || !bytes.Equal(parent, s.parentJSON) {
		return invalidBootstrapRecord("original network custody changed")
	}
	if _, err := NewStateDirectory(s.directory.path); err != nil {
		return err
	}
	identity, err := os.Lstat(s.directory.path)
	if err != nil || !os.SameFile(identity, s.identity) {
		return ErrInvalidStateDirectory
	}
	for path, r := range s.records {
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, r.identity) {
			return ErrInvalidStateFile
		}
		raw, err := readPrivateFile(path, 512<<10)
		if err != nil || !bytes.Equal(raw, r.data) {
			return ErrInvalidStateFile
		}
	}
	return nil
}
func (s *deploymentNetworkResourceStep) write(kind string, value any) ([]byte, error) {
	if err := s.checkDirectory(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 512<<10 {
		return nil, ErrInvalidStateFile
	}
	path := filepath.Join(s.directory.path, "deployment-"+s.request.ResourceID+"-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
	if err := writePrivateFileExclusive(path, raw); err != nil {
		return nil, err
	}
	identity, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	s.records[path] = deploymentAdmissionFile{bytes.Clone(raw), identity}
	saved, err := readPrivateFile(path, 512<<10)
	if err != nil || !bytes.Equal(saved, raw) || s.checkDirectory() != nil {
		return nil, ErrInvalidStateFile
	}
	return raw, nil
}

// A prior result or verified record means this operation needs investigation.
// Refuse it before dispatch, since discovering a conflict only while saving the
// provider response would leave an unjournaled creation attempt.
func (s *deploymentNetworkResourceStep) journalVacant(kinds ...string) bool {
	for _, kind := range kinds {
		path := filepath.Join(s.directory.path, "deployment-"+s.request.ResourceID+"-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Execute consumes the local handle before validation. Any failure requires
// investigation; no retry, compensation, lock release or second insertion is
// hidden here. Partial provider bytes are returned even if persistence fails.
func (s *deploymentNetworkResourceStep) Execute(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, invalidBootstrapRecord("deployment network resource step unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stage := "admission"
	var ownedWorkErr error
	fail := func(raw []byte) ([]byte, error) {
		failure := invalidBootstrapRecord("deployment network resource incomplete at " + stage + "; preserve original evidence and investigate")
		if ownedWorkErr != nil {
			// duringWork supplies only fixed diagnostic text and context causes.
			return bytes.Clone(raw), fmt.Errorf("%w: %w", failure, ownedWorkErr)
		}
		return bytes.Clone(raw), failure
	}
	if s.consumed {
		return fail(nil)
	}
	s.consumed = true
	if ctx == nil || ctx.Err() != nil || s.checkDirectory() != nil || !s.journalVacant("intent", "result", "verification", "verified") {
		return fail(nil)
	}
	started := s.clock().UTC()
	stage = "initial ownership"
	ownership, err := s.owner.Observe(ctx)
	if err != nil {
		return fail(nil)
	}
	approvalUntil := ownership.Record().AuthorizationValidUntil
	if approvalUntil == nil {
		return fail(nil)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fail(nil)
	}
	nonce[6] = (nonce[6] & 15) | 64
	nonce[8] = (nonce[8] & 63) | 128
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", nonce[0:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:16])
	initialOwnership := ownership
	var authorizedUntil time.Time
	var preparation []byte
	stage = "preparation and ownership"
	ownership, err = s.owner.duringWork(ctx, *approvalUntil, func(workCtx context.Context) error {
		var revalidationErr error
		preparation, authorizedUntil, revalidationErr = s.provider.PrepareDeploymentResource(workCtx, s.scope, detachNetworkRequest(s.request), requestID, initialOwnership, s.parentEvidence)
		preparation = bytes.Clone(preparation)
		return revalidationErr
	})
	ownedWorkErr = err
	if err == nil {
		stage = "preparation bounds and freshness"
	}
	validatedAt := s.clock().UTC()
	if err != nil || len(preparation) == 0 || len(preparation) > 128<<10 || !json.Valid(preparation) || authorizedUntil.IsZero() || ctx.Err() != nil || validatedAt.Before(started) || !validatedAt.Before(authorizedUntil) || !ownership.FreshAt(validatedAt) {
		return fail(nil)
	}
	if approvalUntil.Before(authorizedUntil) {
		authorizedUntil = *approvalUntil
	}
	stage = "intent and dispatch admission"
	dispatchedAt := s.clock().UTC()
	if dispatchedAt.Before(validatedAt) || !dispatchedAt.Before(authorizedUntil) || !ownership.FreshAt(dispatchedAt) {
		return fail(nil)
	}
	diskDigest := ""
	if len(s.diskJSON) > 0 {
		diskDigest = fmt.Sprintf("%x", sha256.Sum256(s.diskJSON))
	}
	_, err = s.write("intent", struct {
		Schema              string
		Scope               DeploymentOwnershipScope
		Request             provision.NetworkCreationRequest
		RequestID           string
		DispatchedAt        time.Time
		AuthorizedUntil     time.Time
		Ownership           json.RawMessage
		Preparation         []byte
		ParentCreation      json.RawMessage
		PriorCreationSHA256 string `json:",omitempty"`
		DiskCreationSHA256  string `json:",omitempty"`
	}{s.schema + "IntentV1", s.scope, s.request, requestID, dispatchedAt, authorizedUntil, ownership.JSON(), preparation, s.parentEvidence.JSON(), s.priorDigest(), diskDigest})
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) || s.checkDirectory() != nil || !s.journalVacant("result", "verification", "verified") {
		return fail(nil)
	}
	// Provider insertion includes read-only custody checks before dispatch.
	// Keep the same owner continuously observed through that work, bounded by
	// the unchanged preparation deadline rather than one older observation.
	var response []byte
	var insertErr error
	var receivedAt time.Time
	transportSucceeded := false
	currentOwnership, dispatchErr := s.owner.duringWork(ctx, authorizedUntil, func(workCtx context.Context) error {
		response, insertErr = s.provider.InsertDeploymentResource(workCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation))
		response = bytes.Clone(response)
		receivedAt = s.clock().UTC()
		transportSucceeded = insertErr == nil
		return insertErr
	})
	if receivedAt.IsZero() {
		receivedAt = s.clock().UTC()
	}
	ownership = currentOwnership
	stage = "insert response and result journal"
	// Persist bounded original bytes even on cancellation or an ambiguous provider
	// error. Never serialize raw provider error text into operational records.
	if len(response) > 128<<10 {
		return fail(response)
	}
	_, err = s.write("result", struct {
		Schema, RequestID  string
		Response           []byte
		TransportSucceeded bool
		ReceivedAt         time.Time
	}{s.schema + "ResultV1", requestID, response, transportSucceeded, receivedAt})
	now = s.clock().UTC()
	if err != nil || receivedAt.Before(dispatchedAt) || insertErr != nil || dispatchErr != nil || len(response) == 0 || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) {
		return fail(response)
	}
	verificationStarted := s.clock().UTC()
	if verificationStarted.Before(now) || !verificationStarted.Before(authorizedUntil) || !ownership.FreshAt(verificationStarted) {
		return fail(response)
	}
	stage = "verification and ownership"
	// Verification only reads what was created. It is bounded by the
	// approval under continuous ownership, not by the dispatch admission,
	// which live provider latency can outlast.
	verifyUntil := *approvalUntil
	var proof []byte
	current, err := s.owner.duringWork(ctx, verifyUntil, func(verifyCtx context.Context) error {
		var verifyErr error
		proof, verifyErr = s.provider.VerifyDeploymentResource(verifyCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation), bytes.Clone(response), dispatchedAt, receivedAt)
		proof = bytes.Clone(proof)
		return verifyErr
	})
	ownedWorkErr = err
	now = s.clock().UTC()
	if len(proof) > 128<<10 || (len(proof) != 0 && !json.Valid(proof)) {
		stage = "verification evidence bounds"
		return fail(response)
	}
	// Preserve a completed original operation even if attachment readback fails.
	// This attempt record cannot mark verification or authorize cleanup.
	_, journalErr := s.write("verification", struct {
		Schema, RequestID string
		Evidence          []byte
		Succeeded         bool
		ObservedAt        time.Time
	}{s.schema + "VerificationAttemptV1", requestID, proof, err == nil, now})
	switch {
	case journalErr != nil:
		stage = "verification attempt journal"
	case errors.Is(err, context.DeadlineExceeded):
		stage = "verification deadline"
	case errors.Is(err, context.Canceled):
		stage = "verification cancellation"
	case err != nil:
		stage = "verification provider or ownership refusal"
	case len(proof) == 0:
		stage = "missing verification evidence"
	case ctx.Err() != nil:
		stage = "verification caller cancellation"
	case now.Before(verificationStarted) || !now.Before(verifyUntil):
		stage = "verification authorization window"
	case !current.FreshAt(now):
		stage = "verification ownership freshness"
	default:
		stage = "verified journal and final custody"
	}
	if journalErr != nil || err != nil || len(proof) == 0 || ctx.Err() != nil || now.Before(verificationStarted) || !now.Before(verifyUntil) || !current.FreshAt(now) {
		return fail(response)
	}
	_, err = s.write("verified", struct {
		Schema, RequestID string
		Proof             json.RawMessage
		Ownership         json.RawMessage
	}{s.schema + "VerifiedV1", requestID, proof, current.JSON()})
	finished := s.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(verifyUntil) || !current.FreshAt(finished) || s.checkDirectory() != nil {
		return fail(response)
	}
	return bytes.Clone(response), nil
}

// DeploymentRouterOptions connects the reviewed egress request to the original
// two-subnet workflow. Saved JSON cannot supply the dependency handle.
type DeploymentRouterOptions struct {
	Owner     *DeploymentOwnership
	Approval  DeploymentApproval
	Provider  deploymentNetworkResourceProvider
	Directory StateDirectory
	Clock     func() time.Time
}

// DeploymentRouterEvidence retains original local records, not cleanup authority.
type DeploymentRouterEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentRouterEvidence) JSON() []byte { return e.step.JSON() }
func (s *deploymentNetworkResourceStep) JSON() []byte {
	return newDeploymentCustodyRead().resource(s)
}

func (s *deploymentNetworkResourceStep) custodyJSON(read *deploymentCustodyRead) []byte {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.consumed || len(s.records) != 4 || s.checkDirectoryRead(read) != nil {
		return nil
	}
	records := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(s.directory.path, "deployment-"+s.request.ResourceID+"-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		record, ok := s.records[path]
		if !ok {
			return nil
		}
		records = append(records, bytes.Clone(record.data))
	}
	raw, err := json.Marshal(struct {
		Schema  string
		Scope   DeploymentOwnershipScope
		Records []json.RawMessage
	}{s.schema + "CreationEvidenceV1", s.scope, records})
	if err != nil {
		return nil
	}
	return raw
}
func CreateDeploymentRouter(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence) (DeploymentRouterEvidence, []byte, error) {
	step, raw, err := createDeploymentNetworkResource(ctx, o, parent, nil, "router")
	return DeploymentRouterEvidence{step}, raw, err
}

// DeploymentAddressEvidence retains original address and dependency journals.
// It does not authorize deletion or reconstruct authority from saved JSON.
type DeploymentAddressEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentAddressEvidence) JSON() []byte { return e.step.JSON() }
func CreateDeploymentAddress(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence, router DeploymentRouterEvidence) (DeploymentAddressEvidence, []byte, error) {
	step, raw, err := createDeploymentNetworkResource(ctx, o, parent, router.step, "address")
	return DeploymentAddressEvidence{step}, raw, err
}
func createDeploymentNetworkResource(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence, prior *deploymentNetworkResourceStep, kind string) (*deploymentNetworkResourceStep, []byte, error) {
	fail := func(raw []byte, err error) (*deploymentNetworkResourceStep, []byte, error) {
		return nil, bytes.Clone(raw), err
	}
	if o.Clock == nil || o.Owner == nil || ctx == nil || ctx.Err() != nil || !o.Approval.ValidAt(o.Clock().UTC()) || parent.owner != o.Owner {
		return fail(nil, invalidBootstrapRecord("network resource admission unavailable"))
	}
	o.Owner.mu.Lock()
	matched := !o.Owner.lost && o.Owner.scope == o.Approval.Scope()
	o.Owner.mu.Unlock()
	if !matched {
		return fail(nil, invalidBootstrapRecord("network resource approval scope"))
	}
	plan, err := o.Approval.ReviewedPlan()
	if err != nil {
		return fail(nil, err)
	}
	requests, err := plan.NetworkRequests(o.Clock().UTC())
	if kind == "bootstrap-object" || kind == "host-read-role" || kind == "host-read-binding" {
		requests, err = plan.HostAccessRequests(o.Clock().UTC())
	}
	if kind == "host-identity" || kind == "transfer-identity" {
		requests, err = plan.IdentityRequests(o.Clock().UTC())
	}
	if len(kind) > 7 && kind[:7] == "escrow-" {
		requests, err = plan.EscrowRequests(o.Clock().UTC())
	}
	if strings.HasPrefix(kind, "access-") {
		requests, err = plan.AccessRequests(o.Clock().UTC())
	}
	if slices.Contains(provision.BackupStorageKinds, kind) {
		requests, err = plan.BackupStorageRequests(o.Clock().UTC())
	}
	if kind == "host-metrics-role" || kind == "host-metrics-binding" {
		requests, err = plan.HostMetricsRequests(o.Clock().UTC())
	}
	if err != nil {
		return fail(nil, err)
	}
	var request provision.NetworkCreationRequest
	for _, r := range requests {
		if r.ResourceID == kind {
			request = r
		}
	}
	step, err := newDeploymentNetworkResourceStep(o.Owner, parent, prior, request, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail(nil, err)
	}
	raw, err := step.Execute(ctx)
	if err != nil {
		return fail(raw, err)
	}
	result := step
	if len(result.JSON()) == 0 {
		return fail(raw, invalidBootstrapRecord("network resource completion records changed"))
	}
	return result, bytes.Clone(raw), nil
}

func (s *deploymentNetworkResourceStep) priorDigest() string {
	if len(s.priorJSON) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(s.priorJSON))
}

// DeploymentIdentityEvidence retains the original keyless account creation and
// original dependencies. It is not IAM binding, VM attachment, or cleanup authority.
type DeploymentIdentityEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentIdentityEvidence) JSON() []byte { return e.step.JSON() }

func CreateDeploymentHostIdentity(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence, address DeploymentAddressEvidence) (DeploymentIdentityEvidence, []byte, error) {
	step, raw, err := createDeploymentNetworkResource(ctx, o, parent, address.step, "host-identity")
	return DeploymentIdentityEvidence{step}, raw, err
}
func CreateDeploymentTransferIdentity(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence, host DeploymentIdentityEvidence) (DeploymentIdentityEvidence, []byte, error) {
	step, raw, err := createDeploymentNetworkResource(ctx, o, parent, host.step, "transfer-identity")
	return DeploymentIdentityEvidence{step}, raw, err
}

// DeploymentAdminFirewallEvidence retains original operation and predecessor journals.
// It does not authorize cleanup or prove end-to-end IAP/TLS connectivity.
type DeploymentAdminFirewallEvidence struct {
	step *deploymentNetworkResourceStep
}

func (e DeploymentAdminFirewallEvidence) JSON() []byte { return e.step.JSON() }
func CreateDeploymentAdminFirewall(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence, transfer DeploymentIdentityEvidence) (DeploymentAdminFirewallEvidence, []byte, error) {
	step, raw, err := createDeploymentNetworkResource(ctx, o, parent, transfer.step, "admin-firewall")
	return DeploymentAdminFirewallEvidence{step}, raw, err
}
