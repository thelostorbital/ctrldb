// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

const HostInspectionVMMaintenancePurpose = "vm-maintenance-preview"
const HostInspectionApplicationRotationPurpose = "application-rotation-preview"

const HostInspectionReviewValidity = 30 * time.Minute
const HostInspectionCredentialLifetime = 5 * time.Minute

// HostInspectionReview proposes temporary OS Login access and inspection of
// the original host for a purpose-bound VM maintenance or application rotation proposal. It grants no authority by
// itself. Historical hashes must be independently matched to the
// original records, and current identity and permissions re-read before issuance.
type HostInspectionReview struct {
	Schema                          string             `json:"schema"`
	AccessLevel                     string             `json:"accessLevel"`
	Purpose                         string             `json:"purpose"`
	Account                         string             `json:"account"`
	Project                         string             `json:"project"`
	ProjectNumber                   string             `json:"projectNumber"`
	Environment                     string             `json:"environment"`
	OperationID                     string             `json:"operationId"`
	ApplyOperationID                string             `json:"applyOperationId"`
	ApplyApprovalSHA256             string             `json:"applyApprovalSha256"`
	ApplyApprovedAt                 time.Time          `json:"applyApprovedAt"`
	ApplyPlan                       json.RawMessage    `json:"applyPlan"`
	SourceSHA256                    string             `json:"sourceSha256"`
	EnrollmentSHA256                string             `json:"enrollmentSha256"`
	SessionKeySHA256                string             `json:"sessionKeySha256"`
	Zone                            string             `json:"zone"`
	Instance                        DiskGrowthIdentity `json:"instance"`
	ServiceAccount                  string             `json:"serviceAccount"`
	CredentialLifetimeSeconds       int64              `json:"credentialLifetimeSeconds"`
	CertificateIssuanceAcknowledged bool               `json:"certificateIssuanceAcknowledged"`
	CreatedAt                       time.Time          `json:"createdAt"`
	ValidUntil                      time.Time          `json:"validUntil"`
}

func ParseHostInspectionReview(raw []byte) (HostInspectionReview, error) {
	fail := func() (HostInspectionReview, error) {
		return HostInspectionReview{}, rejected("host inspection review invalid or noncanonical")
	}
	if len(raw) == 0 || len(raw) > MaxPlanBytes+(64<<10) {
		return fail()
	}
	var r HostInspectionReview
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) || r.validate() != nil {
		return fail()
	}
	return r, nil
}

func (r HostInspectionReview) validate() error {
	fail := func() error { return rejected("host inspection review binding invalid") }
	if r.Schema != "HostInspectionReviewV1" || (r.Purpose != HostInspectionVMMaintenancePurpose && r.Purpose != HostInspectionApplicationRotationPurpose) || r.AccessLevel != "os-admin-login" || !r.CertificateIssuanceAcknowledged || !teardownProjectNum.MatchString(r.ProjectNumber) || r.CredentialLifetimeSeconds != int64(HostInspectionCredentialLifetime/time.Second) {
		return fail()
	}
	if !teardownOperationID.MatchString(r.OperationID) || !teardownOperationID.MatchString(r.ApplyOperationID) || r.OperationID == r.ApplyOperationID {
		return fail()
	}
	for _, hash := range []string{r.ApplyApprovalSHA256, r.SourceSHA256, r.EnrollmentSHA256, r.SessionKeySHA256} {
		if !teardownSHA256.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return fail()
		}
	}
	if !growthUTC(r.ApplyApprovedAt) || !growthUTC(r.CreatedAt) || !growthUTC(r.ValidUntil) || !r.ApplyApprovedAt.Before(r.CreatedAt) || !r.CreatedAt.Before(r.ValidUntil) || r.ValidUntil.Sub(r.CreatedAt) > HostInspectionReviewValidity {
		return fail()
	}
	p, err := Parse(r.ApplyPlan)
	if err != nil {
		return fail()
	}
	review, err := p.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return fail()
	}
	cfg, err := sourceConfiguration(p)
	if err != nil || r.Zone != cfg.Zone() || r.Instance.Name != cfg.Instance() || r.ServiceAccount != cfg.HostServiceAccount() {
		return fail()
	}
	id, err := strconv.ParseUint(r.Instance.ID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != r.Instance.ID || !growthUTC(r.Instance.CreatedAt) || r.Instance.CreatedAt.Before(r.ApplyApprovedAt) || r.Instance.CreatedAt.After(r.CreatedAt) {
		return fail()
	}
	return nil
}

func (r HostInspectionReview) ValidAt(at time.Time) bool {
	return r.validate() == nil && growthUTC(at) && !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}
func (r HostInspectionReview) SHA256() (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Steps intentionally do not permit any host service or VM lifecycle change.
func (r HostInspectionReview) Steps() []string {
	if r.validate() != nil {
		return nil
	}
	step := "inspect-original-host"
	if r.Purpose == HostInspectionApplicationRotationPurpose {
		step = "inspect-original-application-rotation"
	}
	return []string{"verify-original-host-and-ownership", "issue-temporary-oslogin-certificate", step, "record-inspection-and-release"}
}
