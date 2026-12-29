// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"time"
)

// TeardownReviewValidity bounds how long a reviewed deletion inventory may be
// approved and executed. It also bounds the teardown lock's authorization, so
// it covers the provider waits of a complete teardown; every resource is
// re-read immediately before its deletion regardless.
const TeardownReviewValidity = 2 * time.Hour

// TeardownKinds is the closed deletion vocabulary in dependency order. A kind
// absent from this list cannot be represented in a review, so an unsupported
// resource can never be selected for deletion.
func TeardownKinds() []string {
	return []string{
		"compute-firewall-application",
		"transfer-job",
		"alert-policy",
		"alert-channel",
		"metric-descriptor",
		"compute-instance-protection",
		"compute-instance",
		"compute-disk",
		"project-binding",
		"iam-role",
		"deny-policy",
		"tag-binding",
		"bucket",
		"tag-value",
		"tag-key",
		"secret",
		"service-account",
		"compute-firewall-admin",
		"compute-address",
		"compute-router",
		"compute-subnetwork",
		"compute-network",
	}
}

// TeardownResource names one original resource by the identity recorded when
// apply verified it. Step is the apply step that created it.
type TeardownResource struct {
	Kind     string `json:"kind"`
	Step     string `json:"step"`
	Name     string `json:"name"`
	ID       string `json:"id"`
	Location string `json:"location,omitempty"`
	Created  string `json:"created,omitempty"`
}

// TeardownRetained lists what teardown deliberately leaves in place and why.
type TeardownRetained struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// TeardownReview is the reviewed, hash-approved inventory of one completed
// disposable deployment. It authorizes nothing by itself.
type TeardownReview struct {
	Schema           string `json:"schema"`
	Class            string `json:"class"`
	Account          string `json:"account"`
	Project          string `json:"project"`
	ProjectNumber    string `json:"projectNumber"`
	Environment      string `json:"environment"`
	ApplyOperationID string `json:"applyOperationId"`
	OperationID      string `json:"operationId"`
	// The original apply approval digest and plan bind every resource name to
	// the reviewed deployment; the plan is evaluated only at ApplyApprovedAt.
	ApplyApprovalSHA256 string             `json:"applyApprovalSha256"`
	ApplyApprovedAt     time.Time          `json:"applyApprovedAt"`
	ApplyPlan           json.RawMessage    `json:"applyPlan"`
	CreatedAt           time.Time          `json:"createdAt"`
	ValidUntil          time.Time          `json:"validUntil"`
	Resources           []TeardownResource `json:"resources"`
	Retained            []TeardownRetained `json:"retained"`
}

var (
	teardownOperationID = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
	// Apply step IDs; alert policy steps carry the check slug, which uses
	// underscores (monitoring-policy-backup_missed).
	teardownStepID     = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,62}$`)
	teardownProjectNum = regexp.MustCompile(`^[1-9][0-9]{5,18}$`)
	teardownSHA256     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	teardownLocation   = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+(-[a-z])?$`)
)

// ParseTeardownReview accepts only canonical bytes of a complete review in
// dependency order with unique resources.
func ParseTeardownReview(raw []byte) (TeardownReview, error) {
	var r TeardownReview
	if len(raw) == 0 || len(raw) > MaxPlanBytes+(512<<10) {
		return r, rejected("teardown review missing or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.More() {
		return TeardownReview{}, rejected("teardown review malformed")
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return TeardownReview{}, rejected("teardown review not canonical")
	}
	if err := r.validate(); err != nil {
		return TeardownReview{}, err
	}
	return r, nil
}

func (r TeardownReview) validate() error {
	if r.Schema != "TeardownReviewV1" || r.Class != "disposable" || r.Account == "" || r.Project == "" || !teardownProjectNum.MatchString(r.ProjectNumber) || r.Environment == "" {
		return rejected("teardown review is not a disposable deployment review")
	}
	if !teardownOperationID.MatchString(r.ApplyOperationID) || !teardownOperationID.MatchString(r.OperationID) || r.ApplyOperationID == r.OperationID {
		return rejected("teardown review operation identities invalid")
	}
	if !teardownSHA256.MatchString(r.ApplyApprovalSHA256) || r.ApplyApprovedAt.IsZero() || r.ApplyApprovedAt.Location() != time.UTC || !r.ApplyApprovedAt.Before(r.CreatedAt) {
		return rejected("teardown review apply binding invalid")
	}
	plan, err := Parse(r.ApplyPlan)
	if err != nil {
		return rejected("teardown review apply plan invalid")
	}
	review, err := plan.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return rejected("teardown review apply plan does not match the deployment")
	}
	if r.CreatedAt.IsZero() || !r.ValidUntil.After(r.CreatedAt) || r.ValidUntil.Sub(r.CreatedAt) > TeardownReviewValidity || r.CreatedAt.Location() != time.UTC || r.ValidUntil.Location() != time.UTC {
		return rejected("teardown review validity invalid")
	}
	if len(r.Resources) == 0 || len(r.Resources) > 256 || r.Retained == nil {
		return rejected("teardown review inventory incomplete")
	}
	if err := validateTeardownResources(r.Resources); err != nil {
		return err
	}
	for _, kept := range r.Retained {
		if kept.Name == "" || kept.Reason == "" {
			return rejected("teardown review retained entry incomplete")
		}
	}
	return nil
}

// validateTeardownResources requires resources in dependency order, each of a
// supported kind, unique, located where its kind is, and every protection
// change paired with the deletion of the same instance.
func validateTeardownResources(resources []TeardownResource) error {
	kinds := TeardownKinds()
	last := -1
	seen := map[string]bool{}
	for _, resource := range resources {
		rank := slices.Index(kinds, resource.Kind)
		key := resource.Kind + "\x00" + resource.Name
		located := slices.Contains([]string{"compute-address", "compute-router", "compute-subnetwork", "compute-instance-protection", "compute-instance", "compute-disk", "tag-binding"}, resource.Kind)
		if rank < last || rank < 0 || !teardownStepID.MatchString(resource.Step) || resource.Name == "" || resource.ID == "" || len(resource.Name) > 1024 || len(resource.ID) > 256 || seen[key] || located != teardownLocation.MatchString(resource.Location) {
			return rejected("teardown review resources unordered, unsupported or duplicated")
		}
		if resource.Kind == "compute-instance-protection" {
			paired := false
			for _, next := range resources {
				if next.Kind == "compute-instance" && next.Name == resource.Name && next.ID == resource.ID && next.Location == resource.Location && next.Created == resource.Created && resource.Created != "" {
					paired = true
				}
			}
			if !paired {
				return rejected("teardown protection change lacks matching instance deletion")
			}
		}
		last = rank
		seen[key] = true
	}
	return nil
}

// ValidAt reports whether the review may still be approved or executed.
func (r TeardownReview) ValidAt(at time.Time) bool {
	return !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}

// SHA256 is the hex digest of the canonical review bytes the operator types.
func (r TeardownReview) SHA256() (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ApplyPlanAt returns the original apply plan and the instant at which it was
// approved. Callers evaluate plan-derived resource shapes only at that
// instant; a historical plan never authorizes new resources.
func (r TeardownReview) ApplyPlanAt() (Plan, time.Time, error) {
	plan, err := Parse(r.ApplyPlan)
	if err != nil {
		return Plan{}, time.Time{}, rejected("teardown review apply plan invalid")
	}
	if review, err := plan.Review(r.ApplyApprovedAt); err != nil || review.Validity != "current" {
		return Plan{}, time.Time{}, rejected("teardown review apply plan invalid")
	}
	return plan, r.ApplyApprovedAt, nil
}
