// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

// FailedApplyCloseReviewValidity bounds how long a reviewed close may be
// approved and executed. Execution re-reads the lock and the records anyway.
const FailedApplyCloseReviewValidity = 2 * time.Hour

// FailedApplyCloseMargin is how long after the failed apply's lease ended the
// close may start. Renewal is impossible once the lease has passed; the margin
// covers clock difference between workstations. (Interim value, owner
// question 6 Dec 2026: one full lease.)
const FailedApplyCloseMargin = 5 * time.Minute

// FailedApplyLock is the failed apply's held environment lock exactly as the
// review observed it. The close releases only this generation.
type FailedApplyLock struct {
	Generation  uint64    `json:"generation"`
	SHA256      string    `json:"sha256"`
	HeartbeatAt time.Time `json:"heartbeatAt"`
	LeaseUntil  time.Time `json:"leaseUntil"`
	ClosableAt  time.Time `json:"closableAt"`
}

// FailedApplyCloseReview is the reviewed, hash-approved closure of one failed
// disposable apply: its held lock and what its records say it created
// (verified resources) or may have created (uncertain steps). It authorizes
// nothing by itself; approving it permits only releasing that exact lock and
// recording the closure, never a deletion.
type FailedApplyCloseReview struct {
	Schema              string             `json:"schema"`
	Class               string             `json:"class"`
	Account             string             `json:"account"`
	Project             string             `json:"project"`
	ProjectNumber       string             `json:"projectNumber"`
	Environment         string             `json:"environment"`
	ApplyOperationID    string             `json:"applyOperationId"`
	OperationID         string             `json:"operationId"`
	ApplyApprovalSHA256 string             `json:"applyApprovalSha256"`
	ApplyApprovedAt     time.Time          `json:"applyApprovedAt"`
	ApplyPlan           json.RawMessage    `json:"applyPlan"`
	Lock                FailedApplyLock    `json:"lock"`
	CreatedAt           time.Time          `json:"createdAt"`
	ValidUntil          time.Time          `json:"validUntil"`
	Resources           []TeardownResource `json:"resources"`
	Uncertain           []string           `json:"uncertain"`
}

// ParseFailedApplyCloseReview accepts only canonical bytes of a complete review.
func ParseFailedApplyCloseReview(raw []byte) (FailedApplyCloseReview, error) {
	var r FailedApplyCloseReview
	if len(raw) == 0 || len(raw) > MaxPlanBytes+(512<<10) {
		return r, rejected("failed apply close review missing or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.More() {
		return FailedApplyCloseReview{}, rejected("failed apply close review malformed")
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return FailedApplyCloseReview{}, rejected("failed apply close review not canonical")
	}
	if err := r.validate(); err != nil {
		return FailedApplyCloseReview{}, err
	}
	return r, nil
}

func (r FailedApplyCloseReview) validate() error {
	if r.Schema != "FailedApplyCloseReviewV1" || r.Class != "disposable" || r.Account == "" || r.Project == "" || !teardownProjectNum.MatchString(r.ProjectNumber) || r.Environment == "" {
		return rejected("failed apply close review is not a disposable deployment review")
	}
	if !teardownOperationID.MatchString(r.ApplyOperationID) || !teardownOperationID.MatchString(r.OperationID) || r.ApplyOperationID == r.OperationID {
		return rejected("failed apply close review operation identities invalid")
	}
	if !teardownSHA256.MatchString(r.ApplyApprovalSHA256) || r.ApplyApprovedAt.IsZero() || r.ApplyApprovedAt.Location() != time.UTC || !r.ApplyApprovedAt.Before(r.CreatedAt) {
		return rejected("failed apply close review apply binding invalid")
	}
	// The apply's manifest class is checked from the apply approval by the
	// review builder and again before the close executes.
	plan, err := Parse(r.ApplyPlan)
	if err != nil {
		return rejected("failed apply close review apply plan invalid")
	}
	review, err := plan.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return rejected("failed apply close review apply plan does not match the deployment")
	}
	l := r.Lock
	if l.Generation == 0 || !teardownSHA256.MatchString(l.SHA256) || l.HeartbeatAt.IsZero() || !l.LeaseUntil.After(l.HeartbeatAt) || !l.ClosableAt.Equal(l.LeaseUntil.Add(FailedApplyCloseMargin)) || l.HeartbeatAt.Before(r.ApplyApprovedAt) {
		return rejected("failed apply close review lock invalid")
	}
	if r.CreatedAt.IsZero() || r.CreatedAt.Before(l.ClosableAt) || !r.ValidUntil.After(r.CreatedAt) || r.ValidUntil.Sub(r.CreatedAt) > FailedApplyCloseReviewValidity || r.CreatedAt.Location() != time.UTC || r.ValidUntil.Location() != time.UTC {
		return rejected("failed apply close review validity invalid")
	}
	if r.Resources == nil || r.Uncertain == nil || len(r.Resources) > 256 || len(r.Uncertain) > 256 {
		return rejected("failed apply close review inventory incomplete")
	}
	if len(r.Resources) > 0 {
		if err := validateTeardownResources(r.Resources); err != nil {
			return err
		}
	}
	for i, step := range r.Uncertain {
		if !teardownStepID.MatchString(step) || slices.Contains(r.Uncertain[:i], step) {
			return rejected("failed apply close review uncertain steps invalid")
		}
	}
	return nil
}

// ValidAt reports whether the review may still be approved or executed.
func (r FailedApplyCloseReview) ValidAt(at time.Time) bool {
	return !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}

// SHA256 is the hex digest of the canonical review bytes the operator types.
func (r FailedApplyCloseReview) SHA256() (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
