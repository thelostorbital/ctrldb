// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errHostInspectionHistory = errors.New("host inspection requires unchanged original creation and enrollment records")

type hostInspectionHistory struct {
	source *diskGrowthSource
	boot   growthBootEvidence
	review provision.HostInspectionReview
	digest string
}

func (h *hostInspectionHistory) current(now time.Time) bool {
	if h == nil || h.source == nil || h.boot.grant == nil || !h.review.ValidAt(now) || !h.source.unchanged() {
		return false
	}
	s, r := h.source, h.review
	files, err := json.Marshal(s.files)
	if err != nil || backupHash(files) != r.SourceSHA256 || now.Before(s.completion.CompletedAt) || r.CreatedAt.Before(s.completion.CompletedAt) {
		return false
	}
	scope := s.approval.Scope()
	enrollment := s.file("deployment-host-enrollment-" + scope.OperationID + ".receipt.json")
	if len(enrollment) == 0 || r.Account != s.inputs.Account || r.Project != s.inputs.Project || r.ProjectNumber != s.number || r.Environment != scope.Environment || r.ApplyOperationID != scope.OperationID || r.ApplyApprovalSHA256 != scope.EnvelopeSHA256 || !r.ApplyApprovedAt.Equal(approvedAt(s.approval)) || !bytes.Equal(r.ApplyPlan, s.plan.JSON()) || r.EnrollmentSHA256 != backupHash(enrollment) || r.SessionKeySHA256 != h.boot.grant.SessionKeySHA256() || r.Zone != s.host.Zone || r.ServiceAccount != s.inputs.ServiceAccount || !sameOriginalMaintenanceIdentity(r.Instance, s.host.Instance) {
		return false
	}
	raw, err := json.Marshal(r)
	return err == nil && backupHash(raw) == h.digest
}

func readHostInspectionHistory(directory control.StateDirectory, raw []byte, now time.Time) (*hostInspectionHistory, error) {
	fail := func() (*hostInspectionHistory, error) { return nil, errHostInspectionHistory }
	r, err := provision.ParseHostInspectionReview(raw)
	if err != nil || !r.ValidAt(now) {
		return fail()
	}
	s, err := readDiskGrowthSource(directory, r.ApplyOperationID, now)
	if err != nil {
		return fail()
	}
	boot, err := s.originalBootEvidence()
	if err != nil {
		return fail()
	}
	h := &hostInspectionHistory{s, boot, r, backupHash(raw)}
	if !h.current(now) {
		return fail()
	}
	return h, nil
}

func hostInspectionApprovalMatches(h *hostInspectionHistory, a control.DeploymentApproval, now time.Time) bool {
	if h == nil || !a.ValidAt(now) || !h.current(now) || backupHash(a.PlanJSON()) != h.digest {
		return false
	}
	_, err := a.ReviewedHostInspection()
	return err == nil
}

// OriginalHostInspectionAccessReview is a local proposal only. Producing or
// importing it never obtains a credential or observes the remote host.
type OriginalHostInspectionAccessReview struct {
	history  *hostInspectionHistory
	document []byte
}

func (v OriginalHostInspectionAccessReview) JSON() []byte { return bytes.Clone(v.document) }
func (v OriginalHostInspectionAccessReview) PrepareApproval(operation, account, hash, environment string, at time.Time) (control.DeploymentApproval, error) {
	if v.history == nil || !v.history.current(at) || backupHash(v.document) != v.history.digest {
		return control.DeploymentApproval{}, errHostInspectionHistory
	}
	return control.PrepareHostInspectionApproval(v.document, operation, account, hash, environment, at)
}

type OriginalHostInspectionAccessReviewOptions struct {
	Directory                                       control.StateDirectory
	Account, Project, ApplyOperationID, OperationID string
}

// ReviewOriginalHostInspectionAccess reads original local evidence. The explicit
// approval it proposes is required before a separate owned workflow may issue
// the temporary admin credential used for the read-only maintenance inspection.
func (c *ReadClient) ReviewOriginalHostInspectionAccess(ctx context.Context, o OriginalHostInspectionAccessReviewOptions) (OriginalHostInspectionAccessReview, error) {
	return c.reviewOriginalHostInspectionAccess(ctx, o, provision.HostInspectionVMMaintenancePurpose)
}

// ReviewOriginalApplicationRotationInspectionAccess proposes temporary access
// for application rotation discovery only. It never issues a credential.
func (c *ReadClient) ReviewOriginalApplicationRotationInspectionAccess(ctx context.Context, o OriginalHostInspectionAccessReviewOptions) (OriginalHostInspectionAccessReview, error) {
	return c.reviewOriginalHostInspectionAccess(ctx, o, provision.HostInspectionApplicationRotationPurpose)
}

func (c *ReadClient) reviewOriginalHostInspectionAccess(ctx context.Context, o OriginalHostInspectionAccessReviewOptions, purpose string) (OriginalHostInspectionAccessReview, error) {
	fail := func() (OriginalHostInspectionAccessReview, error) {
		return OriginalHostInspectionAccessReview{}, errHostInspectionHistory
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !growthOperationPattern.MatchString(o.OperationID) || !growthOperationPattern.MatchString(o.ApplyOperationID) || o.OperationID == o.ApplyOperationID || !accountPattern.MatchString(o.Account) || !runProjectPattern.MatchString(o.Project) {
		return fail()
	}
	started := c.clock().UTC()
	s, err := readDiskGrowthSource(o.Directory, o.ApplyOperationID, started)
	if err != nil || s.inputs.Account != o.Account || s.inputs.Project != o.Project {
		return fail()
	}
	boot, err := s.originalBootEvidence()
	if err != nil {
		return fail()
	}
	files, err := json.Marshal(s.files)
	if err != nil {
		return fail()
	}
	scope := s.approval.Scope()
	r := provision.HostInspectionReview{Schema: "HostInspectionReviewV1", Purpose: purpose, AccessLevel: "os-admin-login", Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Environment: scope.Environment, OperationID: o.OperationID, ApplyOperationID: scope.OperationID, ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: approvedAt(s.approval), ApplyPlan: s.plan.JSON(), SourceSHA256: backupHash(files), EnrollmentSHA256: backupHash(s.file("deployment-host-enrollment-" + scope.OperationID + ".receipt.json")), SessionKeySHA256: boot.grant.SessionKeySHA256(), Zone: s.host.Zone, Instance: provision.DiskGrowthIdentity{Name: s.host.Instance.Name, ID: s.host.Instance.ID, CreatedAt: s.host.Instance.CreatedAt}, ServiceAccount: s.inputs.ServiceAccount, CredentialLifetimeSeconds: int64(provision.HostInspectionCredentialLifetime / time.Second), CertificateIssuanceAcknowledged: true, CreatedAt: started, ValidUntil: started.Add(provision.HostInspectionReviewValidity)}
	raw, err := json.Marshal(r)
	if err != nil {
		return fail()
	}
	if _, err := provision.ParseHostInspectionReview(raw); err != nil {
		return fail()
	}
	h := &hostInspectionHistory{s, boot, r, backupHash(raw)}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !h.current(finished) {
		return fail()
	}
	return OriginalHostInspectionAccessReview{h, raw}, nil
}
