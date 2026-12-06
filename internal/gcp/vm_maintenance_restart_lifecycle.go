// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// OriginalVMRestartLifecycleOptions supplies reviewed admission and a
// previously issued host credential (SessionAccess, which also replaces
// Admission.HostAccess). Credential issuance is not implicit in this API.
type OriginalVMRestartLifecycleOptions struct {
	Admission     OriginalVMMaintenanceAdmissionOptions
	SessionAccess hosttransport.Request
	// ControllerKey must remain available throughout restart and recovery,
	// and must match the independently recorded original enrollment.
	ControllerKey    crypto.Signer
	Holder           control.BootstrapHolderV1
	Version          string
	MaxRecoveryBytes int64
}

// OriginalVMRestartCredentialOptions uses the approved certificate-issuance
// steps; callers supply no SSH signer or reusable host credential.
type OriginalVMRestartCredentialOptions struct {
	Directory                                 control.StateDirectory
	Approval                                  control.DeploymentApproval
	RunningForecastJSON, RetainedForecastJSON []byte
	ControllerKey                             crypto.Signer
	Holder                                    control.BootstrapHolderV1
	Version                                   string
	MaxRecoveryBytes                          int64
}

// RestartOriginalVMWithCredentials issues a preparation credential after
// acquisition, inside the admission once its cost and recovery reads are done,
// then a new recovery credential after verified stop/start. Both transports
// remain bounded by their own certificate and five-minute limit.
func (c *ReadClient) RestartOriginalVMWithCredentials(ctx context.Context, o OriginalVMRestartCredentialOptions) (OriginalVMRestartResult, error) {
	return c.restartOriginalVMLifecycle(ctx, OriginalVMRestartLifecycleOptions{
		Admission:     OriginalVMMaintenanceAdmissionOptions{Directory: o.Directory, Approval: o.Approval, RunningForecastJSON: o.RunningForecastJSON, RetainedForecastJSON: o.RetainedForecastJSON},
		ControllerKey: o.ControllerKey, Holder: o.Holder, Version: o.Version, MaxRecoveryBytes: o.MaxRecoveryBytes,
	}, true)
}

// OriginalVMRestartResult can retain Completion when ownership release fails.
// Released is true only after verified provider release and its durable record.
type OriginalVMRestartResult struct {
	OperationID string          `json:"operationId"`
	Completion  json.RawMessage `json:"completion"`
	Released    bool            `json:"released"`
}

// maintenanceFinalHealthWindow bounds how long after the host's final health
// observation the controller may record the verified restart and release the
// lock (owner decision 2026-12-05). The host protocol keeps its own 30-second
// freshness rule. A release is a full custody revalidation, one conditional
// write and readbacks, about 36 seconds at live provider speed.
const maintenanceFinalHealthWindow = 3 * time.Minute

// This capability is constructed only by the running coordinator. Serialized
// completion bytes cannot authorize release, nor can a completion be reused.
// until is the release deadline: the verified record was written inside the
// recovery evidence; the release is bounded by the final health window, the
// session and the approval, not by that one-minute evidence.
type originalVMRestartCompletion struct {
	parent                      *maintenanceControllerSession
	resumed                     *maintenanceResumeController
	owner                       *control.DeploymentOwnership
	healthAt, verifiedAt, until time.Time
	data                        []byte
	consumed                    bool
}

func (v *originalVMRestartCompletion) result(now time.Time) ([]byte, error) {
	// Both protocol sessions revoke command authority on exit, even on success.
	// This separately constructed capability checks their terminal validations
	// and immutable journals, without reviving either command session.
	if v == nil || v.consumed || v.parent == nil || v.resumed == nil || v.owner == nil ||
		!iamValidUTC(now) || now.Before(v.verifiedAt) || !now.Before(v.until) ||
		now.Before(v.healthAt) || now.Sub(v.healthAt) > maintenanceFinalHealthWindow ||
		!v.parent.finished || !v.resumed.finished || !v.resumed.terminalValidated ||
		v.resumed.parent != v.parent || !v.resumed.controllerCompleted ||
		!v.parent.approval.ValidAt(now) || v.parent.history == nil || !v.parent.history.current(now) ||
		!v.parent.credentialEvidenceUnchanged() || !maintenanceJournalUnchanged(v.parent.journal) || !maintenanceJournalUnchanged(v.resumed.journal) ||
		len(v.data) == 0 || !bytes.Equal(v.data, v.parent.journal.records["restart-completed"].data) {
		return nil, errVMMaintenanceSession
	}
	return bytes.Clone(v.data), nil
}

// RestartOriginalVM acquires original environment ownership and releases it
// only after a completed restart passes fresh, in-process verification.
// Any failure preserves the lock and all records; ambiguous effects must not
// be retried by calling this method again.
func (c *ReadClient) RestartOriginalVM(ctx context.Context, o OriginalVMRestartLifecycleOptions) (result OriginalVMRestartResult, err error) {
	return c.restartOriginalVMLifecycle(ctx, o, false)
}

func (c *ReadClient) restartOriginalVMLifecycle(ctx context.Context, o OriginalVMRestartLifecycleOptions, issue bool) (result OriginalVMRestartResult, err error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil ||
		o.Version == "" || o.MaxRecoveryBytes <= 0 || o.MaxRecoveryBytes > 1<<40 {
		return result, errVMMaintenanceSession
	}
	o.Admission.RunningForecastJSON = bytes.Clone(o.Admission.RunningForecastJSON)
	o.Admission.RetainedForecastJSON = bytes.Clone(o.Admission.RetainedForecastJSON)
	public, keyErr := controllerkey.PublicKey(o.ControllerKey)
	if keyErr != nil {
		return result, errVMMaintenanceSession
	}
	now := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(o.Admission.Directory, o.Admission.Approval.PlanJSON(), now)
	if err != nil || h.review.Action != "restart" || !o.Admission.Approval.ValidAt(now) ||
		backupHash(public) != h.basis.boot.grant.SessionKeySHA256() ||
		!issue && (!originalMaintenanceHostAccessMatches(h.basis, o.SessionAccess, now) ||
			!originalMaintenanceAccessMatches(h.basis, o.SessionAccess, now, vmmaintenance.MaxRestartDuration)) {
		return result, errVMMaintenanceSession
	}
	if _, err := originalMaintenanceApprovedWorkload(h, o.Admission.Approval,
		o.Admission.RunningForecastJSON, o.Admission.RetainedForecastJSON, now); err != nil {
		return result, err
	}
	// Admission, the maintenance session and recovery run over IAP tunnels.
	// Check the local gcloud before the lock, any credential or any journal.
	if err := c.boundary.pinTunnelAtEntry(ctx); err != nil {
		return result, fmt.Errorf("%w: %w", errVMMaintenanceSession, err)
	}
	c.reuseIdentities()
	storage, err := openReleasedDeploymentStorage(c, o.Admission.Approval, o.Admission.Directory)
	if err != nil {
		return result, err
	}
	owner, err := acquireReleasedDeploymentOwnership(ctx, storage, o.Holder, o.Version)
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			_ = owner.manager.Stop(context.Background())
		}
	}()
	credential := issuedMaintenanceHostCredential(o.SessionAccess)
	if issue {
		// Issued when the admission takes it, inside the owned stage, after the
		// cost and recovery reads (about four minutes at live provider speed,
		// longer than the credential lives when issued before them).
		credential = &maintenanceHostCredential{issue: func(ctx context.Context) (hosttransport.Request, *maintenanceCredentialEvidence, error) {
			at := c.clock().UTC()
			until := maintenanceEarliestDeadline(at, at.Add(5*time.Minute), o.Admission.Approval.ValidUntil(), h.basis.recovery.validUntil)
			j, err := prepareVMMaintenanceCredentialJournal(o.Admission.Directory, h, o.Admission.Approval, at, until)
			if err != nil {
				return hosttransport.Request{}, nil, err
			}
			issued, err := c.issueVMMaintenanceCredential(ctx, j, owner.binding)
			if err != nil {
				return hosttransport.Request{}, nil, err
			}
			evidence, err := freezeMaintenanceCredential(issued, h, o.Admission.Approval, c.clock().UTC())
			if err != nil {
				return hosttransport.Request{}, nil, err
			}
			return issued.access, evidence, nil
		}}
	}
	complete, err := c.restartOwnedOriginalVMWithCredentials(ctx, OriginalVMRestartOptions{
		Owned:            OriginalVMMaintenanceOwnedInspectionOptions{Admission: o.Admission, Owner: owner.binding, ControllerKey: o.ControllerKey},
		MaxRecoveryBytes: o.MaxRecoveryBytes}, credential, issue)
	if err != nil {
		if failure := credential.issueFailure(); failure != nil {
			return result, failure
		}
		return result, err
	}
	return c.finishOriginalVMRestart(ctx, storage, owner.binding, owner.manager, complete)
}

func (c *ReadClient) finishOriginalVMRestart(ctx context.Context, storage *releasedDeploymentStorage,
	owner *control.DeploymentOwnership, manager *control.OwnershipManager, complete *originalVMRestartCompletion) (result OriginalVMRestartResult, err error) {
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || storage == nil || storage.journal == nil || owner == nil ||
		manager == nil || complete == nil || complete.owner != owner {
		return result, errVMMaintenanceSession
	}
	journal := storage.journal
	for _, kind := range []string{"deployment-terminal-intent", "deployment-terminal-result", "deployment-terminal-uncertain"} {
		if _, err := os.Lstat(journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return result, errVMMaintenanceSession
		}
	}
	if _, err := complete.result(c.clock().UTC()); err != nil {
		return result, err
	}
	if _, err := owner.Observe(ctx); err != nil {
		return result, err
	}
	data, err := complete.result(c.clock().UTC())
	if err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, errVMMaintenanceSession
	}
	result = OriginalVMRestartResult{OperationID: complete.parent.approval.Scope().OperationID, Completion: data}
	outcomes, err := json.Marshal(result)
	if err != nil {
		return result, errVMMaintenanceSession
	}
	if err = journal.write("deployment-terminal-intent", struct {
		Schema, OperationID, OutcomesSHA256 string
		RecordedAt                          time.Time
	}{"DeploymentTerminalIntentV1", result.OperationID, backupHash(outcomes), c.clock().UTC()}); err != nil {
		return result, err
	}
	if _, err := complete.result(c.clock().UTC()); err != nil || ctx.Err() != nil || !journal.unchanged() {
		return result, errVMMaintenanceSession
	}
	storage.mu.Lock()
	if storage.restartCompletion != nil || storage.approval.Scope() != complete.parent.approval.Scope() {
		storage.mu.Unlock()
		return result, errVMMaintenanceSession
	}
	storage.restartCompletion = complete
	storage.mu.Unlock()
	released, releaseErr := manager.Release(ctx)
	storage.mu.Lock()
	complete.consumed = true
	storage.mu.Unlock()
	if releaseErr != nil || released.SHA256 == "" {
		_ = journal.write("deployment-terminal-uncertain", struct{ Schema string }{"DeploymentTerminalUncertainV1"})
		return result, errVMMaintenanceSession
	}
	if err = journal.write("deployment-terminal-result", struct {
		Schema, OperationID, ReleasedSHA256 string
		Released                            control.ProviderObjectDescriptorV1
		Result                              OriginalVMRestartResult
		CompletedAt                         time.Time
	}{"OriginalVMRestartLifecycleCompletedV1", result.OperationID, released.SHA256, released.Descriptor, result, c.clock().UTC()}); err != nil {
		return result, err
	}
	result.Released = true
	return result, nil
}
