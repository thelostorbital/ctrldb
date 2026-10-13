// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// restoreCleanupReserve is kept at the end of the approval for deleting the
// target: rehearsal work stops this long before the approval expires, while
// the lock can still be renewed and every deletion is still admitted.
const restoreCleanupReserve = 20 * time.Minute

// restoreMinimumValidity is the shortest review worth approving: the
// cleanup reserve plus time to create, prepare and restore a small target.
const restoreMinimumValidity = restoreCleanupReserve + 30*time.Minute

var errRestoreRehearsal = errors.New("restore rehearsal stopped; the environment lock and every record are preserved; investigate before any new operation")

// RestoreRehearsalOptions are the reviewed inputs of one approved rehearsal.
// The host release and runtime are the source deployment's reviewed ones.
type RestoreRehearsalOptions struct {
	Approval                 control.DeploymentApproval
	Directory                control.StateDirectory
	Holder                   control.BootstrapHolderV1
	Version                  string
	Executable, Archive, Key []byte
	Runtime                  hosttransport.RuntimePayload
	Progress                 func(stage string)
}

// RestoreRehearsalResult reports the verified restores, the evidence-based
// deletion of every temporary resource, and whether the lock was released.
type RestoreRehearsalResult struct {
	Restores []hostoperation.RestoreRehearsalReceipt `json:"restores"`
	Cleanup  []TeardownOutcome                       `json:"cleanup"`
	Released bool                                    `json:"released"`
}

// RehearseRestore runs one approved isolated restore rehearsal under its own
// continuous environment lock: it creates the reviewed target beside the
// completed deployment, copies the backup prefix into an operation-scoped
// bucket, prepares the target host, restores the reviewed base backup and a
// later point in time, verifies the synthetic canaries, then deletes every
// resource it created by recorded identity and releases the lock.
//
// A failure after creation still deletes the verified target. The lock is
// released only when no dispatch was ambiguous and every created resource is
// verified absent; otherwise it stays held for investigation.
func (c *ReadClient) RehearseRestore(ctx context.Context, o RestoreRehearsalOptions) (result RestoreRehearsalResult, err error) {
	// A long operation reuses recent identity checks (owner decision 2026-10-12).
	c.reuseIdentities()
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || o.Version == "" || o.Runtime == nil {
		return result, errRestoreRehearsal
	}
	progress := func(stage string) {
		if o.Progress != nil {
			o.Progress(stage)
		}
	}
	review, err := o.Approval.ReviewedRestore()
	workUntil := o.Approval.ValidUntil().Add(-restoreCleanupReserve)
	if err != nil || !o.Approval.ValidAt(c.clock().UTC()) || !c.clock().UTC().Before(workUntil) {
		return result, errRestoreRehearsal
	}
	target, plan, err := review.Target()
	if err != nil {
		return result, errRestoreRehearsal
	}
	requests, err := restoreTargetRequests(plan, review.CreatedAt)
	if err != nil {
		return result, err
	}
	inputs, err := plan.HostBootstrap(review.CreatedAt)
	if err != nil || inputs.Instance != target.Instance || inputs.ServiceAccount != target.ServiceAccount || inputs.DataDisk != target.DataDisk {
		return result, errRestoreRehearsal
	}
	sourceResources, err := readTeardownRecords(o.Directory, review.ApplyOperationID)
	if err != nil {
		return result, err
	}
	var network, subnet provision.TeardownResource
	for _, r := range sourceResources {
		switch {
		case r.Kind == "compute-network":
			network = r
		case r.Kind == "compute-subnetwork" && r.Step == "restore-subnet":
			subnet = r
		}
	}
	if network.ID == "" || subnet.ID == "" || subnet.Name != target.Subnet {
		return result, errRestoreRehearsal
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return result, errRestoreRehearsal
	}
	progress("control storage and environment ownership")
	storage, err := openReleasedDeploymentStorage(c, o.Approval, o.Directory)
	if err != nil {
		return result, err
	}
	owner, err := acquireReleasedDeploymentOwnership(ctx, storage, runtime, o.Holder, o.Version)
	if err != nil {
		return result, err
	}
	scope := o.Approval.Scope()
	journal := storage.journal
	base := teardownTarget{Account: scope.Account, Project: scope.Project}
	in := restoreCreateInput{
		base: base, requests: requests, network: network, subnet: subnet,
		account: target.ServiceAccount, address: target.Configuration.PrivateAddress(),
		bucket: restoreStorageTarget{Account: scope.Account, Project: scope.Project, Kind: "bucket", Bucket: target.Bucket, Location: target.Configuration.Region(), Labels: map[string]string{"managed-by": "ctrldb", "purpose": "restore-rehearsal", "operation": scope.OperationID}},
		home:   review.Source.Bucket, prefix: strings.TrimSuffix(review.Source.Prefix, "/") + "/",
		backup: review.Backup, maxCopyBytes: review.MaxCopyBytes,
	}
	var ambiguous bool
	var mu sync.Mutex
	ops := c.restoreOperations(ctx, runtime, o.Approval, owner, journal, in, progress, func() { mu.Lock(); ambiguous = true; mu.Unlock() })
	// Creation and the rehearsal itself stop at the cleanup reserve; deletion
	// below keeps the operation's own context.
	workCtx, stopWork := context.WithDeadline(ctx, workUntil)
	workOps := c.restoreOperations(workCtx, runtime, o.Approval, owner, journal, in, progress, func() { mu.Lock(); ambiguous = true; mu.Unlock() })
	progress("isolated restore target")
	state, createErr := createRestoreTarget(workCtx, workOps, in)
	var sessionErr error
	if createErr == nil {
		result.Restores, sessionErr = c.rehearseOnTarget(workCtx, o, review, plan, target.Configuration, inputs, owner, in, state, runtime, progress)
	}
	stopWork()
	// Delete whatever was created, by recorded identity, even after a stop.
	progress("deleting the restore target")
	teardown := ops.teardown()
	teardown.remove = func(step string, t teardownTarget) ([]byte, error) {
		if !o.Approval.ValidAt(c.clock().UTC()) || !t.validDelete() {
			return nil, errTeardown
		}
		ownership, err := owner.binding.Observe(ctx)
		if err != nil {
			return nil, errTeardown
		}
		if journal.write(step+"-intent", struct {
			Schema    string
			Target    teardownTarget
			Ownership json.RawMessage
		}{"RestoreCleanupIntentV1", t, ownership.JSON()}) != nil {
			return nil, errTeardown
		}
		raw, err := c.boundary.deleteTeardownResource(ctx, runtime, t)
		if recordErr := journal.write(step+"-result", struct {
			Response  json.RawMessage
			Succeeded bool
		}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
			return nil, errTeardown
		}
		return raw, nil
	}
	cleanup := provision.TeardownReview{Account: scope.Account, Project: scope.Project, Resources: restoreCleanupOrder(state.Inventory)}
	for i := range cleanup.Resources {
		cleanup.Resources[i].Step = "cleanup-" + cleanup.Resources[i].Step
	}
	result.Cleanup, err = runTeardown(ctx, teardown, cleanup)
	mu.Lock()
	uncertain := ambiguous
	mu.Unlock()
	if err != nil || uncertain {
		_ = owner.manager.Stop(context.Background())
		return result, fmt.Errorf("%w: target cleanup incomplete or a creation was ambiguous", errRestoreRehearsal)
	}
	outcome := "verified"
	failure := errors.Join(createErr, sessionErr)
	if failure != nil {
		outcome = "failed-cleaned"
	}
	progress("closure and lock release")
	encoded, _ := json.Marshal(result)
	if journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", scope.OperationID, backupHash(encoded), c.clock().UTC()}) != nil {
		_ = owner.manager.Stop(context.Background())
		return result, errRestoreRehearsal
	}
	released, releaseErr := owner.manager.Release(ctx)
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		return result, fmt.Errorf("%w: lock release uncertain", errRestoreRehearsal)
	}
	if journal.write("deployment-terminal-result", struct {
		Schema, OperationID, Outcome, ReleasedSHA256 string
		Released                                     control.ProviderObjectDescriptorV1
		Result                                       RestoreRehearsalResult
		CompletedAt                                  time.Time
	}{"RestoreRehearsalCompletionV1", scope.OperationID, outcome, released.SHA256, released.Descriptor, result, c.clock().UTC()}) != nil {
		return result, errRestoreRehearsal
	}
	result.Released = true
	if failure != nil {
		return result, fmt.Errorf("%w: rehearsal failed; the target was deleted and the lock released: %w", errRestoreRehearsal, failure)
	}
	return result, nil
}

// restoreOperations binds the rehearsal's provider effects to its owner and
// journal. Every creation is intent-recorded under fresh ownership evidence,
// dispatched exactly once and result-recorded; an error marks it ambiguous.
func (c *ReadClient) restoreOperations(ctx context.Context, runtime sdkRuntime, approval control.DeploymentApproval, owner *releasedDeploymentOwnership, journal *deploymentWriteJournalFiles, in restoreCreateInput, progress func(string), uncertain func()) restoreOperations {
	scope := approval.Scope()
	return restoreOperations{
		now:   func() time.Time { return c.clock().UTC() },
		wait:  waitMonitoring,
		stage: progress,
		read:  c.teardownReader(ctx, runtime),
		list: func() ([]RestoreObject, error) {
			return c.listRestoreObjects(ctx, runtime, scope.Account, scope.Project, in.home, in.prefix)
		},
		policy: func() ([]byte, error) {
			common, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: scope.Account, project: scope.Project})
			if err != nil {
				return nil, err
			}
			return c.run(ctx, "restore project policy", iamProjectPolicyGetArguments(common).arguments)
		},
		create: func(step string, insert restoreInsert) ([]byte, time.Time, time.Time, error) {
			if !approval.ValidAt(c.clock().UTC()) || !insert.valid() {
				return nil, time.Time{}, time.Time{}, errRestoreCreate
			}
			ownership, err := owner.binding.Observe(ctx)
			if err != nil {
				return nil, time.Time{}, time.Time{}, errRestoreCreate
			}
			if journal.write(step+"-intent", struct {
				Schema    string
				Insert    restoreInsert
				Ownership json.RawMessage
			}{"RestoreCreateIntentV1", insert, ownership.JSON()}) != nil {
				return nil, time.Time{}, time.Time{}, errRestoreCreate
			}
			sent := c.clock().UTC()
			raw, err := c.dispatchRestoreInsert(ctx, runtime, insert)
			received := c.clock().UTC()
			if recordErr := journal.write(step+"-result", struct {
				Response       json.RawMessage
				Succeeded      bool
				Sent, Received time.Time
			}{json.RawMessage(validJSONOrNull(raw)), err == nil, sent, received}); recordErr != nil || err != nil {
				uncertain()
				return nil, time.Time{}, time.Time{}, errRestoreCreate
			}
			return raw, sent, received, nil
		},
		record:    journal.write,
		requestID: newMonitoringRequestID,
	}
}

// dispatchRestoreInsert sends one validated insertion through its fixed
// pinned-SDK program.
func (c *ReadClient) dispatchRestoreInsert(ctx context.Context, runtime sdkRuntime, i restoreInsert) ([]byte, error) {
	b := c.boundary
	switch {
	case i.Identity != nil:
		return b.insertProvisionedIdentity(ctx, runtime, *i.Identity)
	case i.HostAccess != nil:
		return b.insertHostAccess(ctx, runtime, *i.HostAccess)
	case i.Firewall != nil:
		return b.insertProvisionedFirewall(ctx, runtime, *i.Firewall)
	case i.Address != nil:
		return b.insertProvisionedAddress(ctx, runtime, *i.Address)
	case i.Disk != nil:
		return b.insertProvisionedDisk(ctx, runtime, *i.Disk)
	case i.Instance != nil:
		return b.insertProvisionedInstance(ctx, runtime, *i.Instance)
	case i.Storage != nil && i.Storage.Kind == "copy":
		raw, _, err := c.copyRestoreObject(ctx, runtime, *i.Storage)
		return raw, err
	case i.Storage != nil:
		raw, _, err := c.mutateRestoreStorage(ctx, runtime, *i.Storage)
		return raw, err
	}
	return nil, errRestoreCreate
}

// rehearseOnTarget prepares the verified target host and runs its restore
// session to both verified restores.
func (c *ReadClient) rehearseOnTarget(ctx context.Context, o RestoreRehearsalOptions, review provision.RestoreReview, plan provision.Plan, configuration config.ProvisioningConfiguration, inputs provision.HostBootstrapInputs, owner *releasedDeploymentOwnership, in restoreCreateInput, state restoreTargetState, runtime sdkRuntime, progress func(string)) ([]hostoperation.RestoreRehearsalReceipt, error) {
	created, err := time.Parse(time.RFC3339Nano, state.Instance.Created)
	if err != nil {
		return nil, errRestoreRehearsal
	}
	env := &restoreHostEnvironment{read: c, runtime: runtime, approval: o.Approval, review: review, plan: plan, configuration: configuration, inputs: inputs, binding: owner.binding, directory: o.Directory, base: in.base, in: in, target: state, vm: ComputeIdentity{Name: state.Instance.Name, ID: state.Instance.ID, CreatedAt: created.UTC()}, projectNumber: review.ProjectNumber, stages: map[*deploymentHostInstaller]string{}, verified: map[string][]byte{}, journals: map[string]*deploymentWriteJournalFiles{}}
	progress("target host installation")
	installed, err := env.restoreInstallHost(ctx, o.Executable, o.Archive, o.Key)
	if err != nil {
		return nil, err
	}
	progress("target data volume")
	volume, err := env.restorePrepareVolume(ctx, installed)
	if err != nil {
		return nil, err
	}
	progress("target runtime")
	staged, err := env.restoreStageRuntime(ctx, installed, o.Runtime)
	if err != nil {
		return nil, err
	}
	progress("target controller enrollment")
	enrolled, err := env.restoreEnrollHost(ctx, installed, volume, staged)
	if err != nil {
		return nil, err
	}
	progress("base and point-in-time restores")
	return env.runRestoreSession(ctx, installed, enrolled)
}

// runRestoreSession starts the enrolled restore-mode runner over a fresh
// authenticated stream and keeps target evidence fresh while it runs.
func (e *restoreHostEnvironment) runRestoreSession(ctx context.Context, installed *deploymentHostInstaller, enrolled *deploymentHostEnrollment) ([]hostoperation.RestoreRehearsalReceipt, error) {
	if enrolled == nil || enrolled.controllerKey == nil || !e.priorVerified("restore-install", "restore-volume", "restore-runtime", "restore-enrollment") {
		return nil, errRestoreHost
	}
	a, err := e.newStage("restore-session", installed)
	if err != nil {
		return nil, err
	}
	a.deadline = enrolled.expires
	if e.approval.ValidUntil().Before(a.deadline) {
		a.deadline = e.approval.ValidUntil()
	}
	info, err := os.Lstat(e.directory.Path())
	if err != nil {
		return nil, errRestoreHost
	}
	a.journal = &deploymentWriteJournalFiles{directory: e.directory, directoryInfo: info, prefix: "restore-host-session-" + e.approval.Scope().OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "sign-intent", "sign-result", "outcome"} {
		if _, err := os.Lstat(a.journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return nil, errRestoreHost
		}
	}
	if err := a.journal.write("intent", struct {
		Schema, EnrollmentSHA256 string
		ExpiresAt                time.Time
	}{"RestoreHostSessionIntentV1", backupHash(e.verified["restore-enrollment"]), a.deadline}); err != nil {
		return nil, err
	}
	s := &restoreHostSession{env: e, access: a, runner: bytes.Clone(enrolled.runner), issued: map[string][]byte{}, verified: map[string][]byte{}}
	refresh := func() error {
		until, err := a.revalidateUntil(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil || s.failed {
			s.failed, s.until = true, time.Time{}
			return errRestoreHost
		}
		s.until = until
		return nil
	}
	if err := refresh(); err != nil {
		return nil, err
	}
	if err := a.authorize(ctx); err != nil {
		return nil, err
	}
	access := a.request.SSH
	access.ExpiresAt, access.SessionKeySHA256 = a.deadline.Truncate(time.Second), backupHash(enrolled.public)
	if err := refresh(); err != nil {
		return nil, err
	}
	conn, err := e.read.boundary.startIAP(ctx, iapTarget{e.inputs.Account, e.inputs.Project, e.inputs.Zone, e.inputs.Instance}, access.ExpiresAt)
	if err != nil {
		return nil, err
	}
	stream, err := hosttransport.Open(ctx, conn, access)
	if err != nil {
		return nil, err
	}
	sessionCtx, cancel := context.WithDeadline(ctx, access.ExpiresAt)
	defer cancel()
	refreshed := make(chan struct{})
	go func() {
		defer close(refreshed)
		for {
			// Target evidence stays fresh well inside its own lifetime.
			if waitMonitoring(sessionCtx, e.read.evidenceTTL/2) != nil || refresh() != nil {
				return
			}
		}
	}()
	key := enrolled.controllerKey()
	session, err := control.RunRestoreHostSession(sessionCtx, control.RestoreHostSessionOptions{Owner: e.binding, RunnerInput: enrolled.runner, ControllerKey: key, Directory: e.directory, Gate: s, Clock: e.read.clock, Stream: stream})
	clear(key)
	cancel()
	<-refreshed
	outcomeErr := a.journal.write("outcome", struct {
		Schema   string
		Session  control.RestoreHostSessionResult
		Verified map[string][]byte
	}{"RestoreHostSessionOutcomeV1", session, s.verified})
	if err != nil {
		return session.Restores, err
	}
	if outcomeErr != nil || len(session.Restores) != 2 {
		return session.Restores, errRestoreHost
	}
	return session.Restores, nil
}
