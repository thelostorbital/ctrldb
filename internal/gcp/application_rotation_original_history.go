// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Original custody is local evidence, not current database or secret state.
// Only the full V2 approval can bind it to a new rotation operation. Provider
// and native admission must independently refresh before each effect.
type originalApplicationRotationHistory struct {
	application *ApplicationHistory
	review      hostoperation.ApplicationRotationReview
	approval    control.DeploymentApproval
	digest      string
	sourceSHA   string
}

func readOriginalApplicationRotationHistory(directory control.StateDirectory, a control.DeploymentApproval, now time.Time) (*originalApplicationRotationHistory, error) {
	r, err := a.ReviewedApplicationRotation()
	if err != nil || !a.ValidAt(now) {
		return nil, errApplicationHistory
	}
	h, err := ReadApplicationHistory(directory, r.ApplyOperationID, now)
	if err != nil {
		return nil, errApplicationHistory
	}
	// Load the original backup records before sealing the source snapshot. Later
	// recovery readers operate on detached snapshots and cannot expand custody.
	if _, err = h.source.originalBackupConfiguration(); err != nil {
		return nil, errApplicationHistory
	}
	return bindOriginalApplicationRotationHistory(h, a, now)
}

func bindOriginalApplicationRotationHistory(h *ApplicationHistory, a control.DeploymentApproval, now time.Time) (*originalApplicationRotationHistory, error) {
	r, err := a.ReviewedApplicationRotation()
	if err != nil || h == nil || h.source == nil {
		return nil, errApplicationHistory
	}
	files, err := json.Marshal(h.source.files)
	if err != nil {
		return nil, errApplicationHistory
	}
	v := &originalApplicationRotationHistory{h, r, a, backupHash(a.PlanJSON()), backupHash(files)}
	if !v.matches(a, now) {
		return nil, errApplicationHistory
	}
	return v, nil
}

func (h *originalApplicationRotationHistory) matches(a control.DeploymentApproval, now time.Time) bool {
	if h == nil || h.application == nil || h.application.source == nil || h.application.grant == nil || !iamValidUTC(now) || !a.ValidAt(now) || !bytes.Equal(a.JSON(), h.approval.JSON()) {
		return false
	}
	r, err := a.ReviewedApplicationRotation()
	if err != nil || !sameGrowthRecord(r, h.review) || backupHash(a.PlanJSON()) != h.digest {
		return false
	}
	application, s := h.application, h.application.source
	files, err := json.Marshal(s.files)
	if err != nil || backupHash(files) != h.sourceSHA || !s.unchanged() || backupHash(application.data) != application.digest || r.CreatedAt.Before(s.completion.CompletedAt) || now.Before(s.completion.CompletedAt) {
		return false
	}
	original, scope := s.approval.Scope(), a.Scope()
	if scope.Account != original.Account || scope.Project != original.Project || scope.Environment != original.Environment || scope.OperationID == original.OperationID || r.ApplyOperationID != original.OperationID || r.Account != s.inputs.Account || r.Environment != original.Environment || r.Observation.Resources != application.grant.Configuration().Resources || r.ApplyCompletionSHA256 != backupHash(s.files["deployment-storage-admission-"+original.OperationID+".deployment-terminal-result.json"]) || r.EnrollmentSHA256 != backupHash(s.files["deployment-host-enrollment-"+original.OperationID+".receipt.json"]) {
		return false
	}
	desired, err := host.RenderProvisionedAccess(application.configuration)
	if err != nil || !r.Observation.MatchesOriginal(application.grant, desired, application.receipt, r.CreatedAt.Add(-time.Minute), r.CreatedAt) {
		return false
	}
	for _, p := range desired.Profiles() {
		if p.Name != r.Profile {
			continue
		}
		if r.ActiveUser != p.User || r.StandbyUser != p.StandbyUser || r.Secret != p.Secret {
			return false
		}
		for _, pair := range r.Observation.Pairs {
			if pair.Profile == r.Profile {
				return pair.A.User == p.User && pair.B.User == p.StandbyUser && pair.A.State == "active" && pair.B.State == "authorizationLocked" && pair.ConnectionsB.Active == 0 && pair.ConnectionsB.Idle == 0
			}
		}
	}
	return false
}

// Rotation reviews bind the original completion and enrollment instead of
// embedding an old apply plan. Resolve that plan only through checked local
// custody. A rotation approval by itself must continue to fail controlPlan.
func controlPlanForOriginalRotation(a control.DeploymentApproval, h *originalApplicationRotationHistory, now time.Time) (provision.Plan, func(time.Time) time.Time, error) {
	if h == nil {
		return controlPlan(a)
	}
	if !h.matches(a, now) {
		return provision.Plan{}, nil, errReleasedDeploymentStorage
	}
	s := h.application.source
	at := approvedAt(s.approval)
	return s.plan, func(time.Time) time.Time { return at }, nil
}

func openOriginalApplicationRotationStorage(c *ReadClient, h *originalApplicationRotationHistory) (*releasedDeploymentStorage, error) {
	if c == nil || c.clock == nil || h == nil {
		return nil, errReleasedDeploymentStorage
	}
	started := c.clock().UTC()
	if !h.matches(h.approval, started) {
		return nil, errReleasedDeploymentStorage
	}
	s := h.application.source
	a := s.approval.Scope()
	binding := releasedBinding{a.OperationID, a.EnvelopeSHA256, s.number, s.approval.PlanJSON(), approvedAt(s.approval)}
	storage, err := openReleasedDeploymentStorageWithBinding(c, h.approval, s.directory, binding)
	finished := c.clock().UTC()
	if err != nil || finished.Before(started) || !h.matches(h.approval, finished) {
		return nil, errReleasedDeploymentStorage
	}
	if storage.journal.write("rotation-original-history", struct {
		Schema, ApprovalSHA256, ReviewSHA256, SourceSHA256, ApplicationHistorySHA256 string
	}{"ApplicationRotationOriginalHistoryV1", h.approval.Scope().EnvelopeSHA256, h.digest, h.sourceSHA, h.application.digest}) != nil {
		return nil, errReleasedDeploymentStorage
	}
	after := c.clock().UTC()
	if after.Before(finished) || !h.matches(h.approval, after) {
		return nil, errReleasedDeploymentStorage
	}
	storage.rotationHistory = h
	storage.last = after
	return storage, nil
}
