// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var ErrApplicationRotationRequest = errors.New("application rotation request unavailable, expired or mismatched")

const MaxApplicationRotationRequestBytes = 128 << 10
const ApplicationRotationRequestLifetime = 2 * time.Minute

// ApplicationRotationReview identifies the original deployment and the one
// profile to rotate. Observation is review evidence, not a live database read.
// Protection and secret metadata must be independently refreshed by admission.
// V1 covers preparation only; V2 also binds an explicit lifecycle policy.
// Neither review replaces live admission or grants mutation authority by itself.
type ApplicationRotationReview struct {
	Schema                string                        `json:"schema"`
	Account               string                        `json:"account"`
	Environment           string                        `json:"environment"`
	OperationID           string                        `json:"operationId"`
	ApplyOperationID      string                        `json:"applyOperationId"`
	ApplyCompletionSHA256 string                        `json:"applyCompletionSHA256"`
	EnrollmentSHA256      string                        `json:"enrollmentSHA256"`
	Profile               string                        `json:"profile"`
	ActiveUser            string                        `json:"activeUser"`
	StandbyUser           string                        `json:"standbyUser"`
	Secret                string                        `json:"secret"`
	SecretMetadataSHA256  string                        `json:"secretMetadataSHA256"`
	ProtectionSHA256      string                        `json:"protectionSHA256"`
	Observation           ApplicationUsersObservation   `json:"observation"`
	CreatedAt             time.Time                     `json:"createdAt"`
	ValidUntil            time.Time                     `json:"validUntil"`
	Lifecycle             *ApplicationRotationLifecycle `json:"lifecycle,omitempty"`
}

// ApplicationRotationRequest carries a fresh ownership snapshot authenticated
// separately by the enrolled controller. Parsing grants no mutation capability.
type ApplicationRotationRequest struct {
	Schema            string                    `json:"schema"`
	Review            ApplicationRotationReview `json:"review"`
	ApprovalSHA256    string                    `json:"approvalSHA256"`
	AcquisitionSHA256 string                    `json:"acquisitionSHA256"`
	Lock              json.RawMessage           `json:"lock"`
	LockGeneration    string                    `json:"lockGeneration"`
	IssuedAt          time.Time                 `json:"issuedAt"`
	ValidUntil        time.Time                 `json:"validUntil"`
}

type ParsedApplicationRotationRequest struct {
	request ApplicationRotationRequest
	binding hostlock.ReviewBinding
	prior   hostlock.Held
	digest  string
	// Set only by signature verification, never by parsing unsigned requests.
	envelope []byte
}

func ParseApplicationRotationRequest(raw []byte, now time.Time) (ParsedApplicationRotationRequest, error) {
	fail := func() (ParsedApplicationRotationRequest, error) {
		return ParsedApplicationRotationRequest{}, ErrApplicationRotationRequest
	}
	if len(raw) == 0 || len(raw) > MaxApplicationRotationRequestBytes || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var r ApplicationRotationRequest
	if json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "HostApplicationRotationRequestV1" || !validBootNumber(r.LockGeneration) {
		return fail()
	}
	for _, hash := range []string{r.ApprovalSHA256, r.AcquisitionSHA256} {
		if !hashPattern.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return fail()
		}
	}
	reviewRaw, err := json.Marshal(r.Review)
	if err != nil {
		return fail()
	}
	v, err := ParseApplicationRotationReview(reviewRaw, now)
	if err != nil {
		return fail()
	}
	if r.IssuedAt.Location() != time.UTC || r.IssuedAt.Before(v.CreatedAt) || now.Before(r.IssuedAt) || r.ValidUntil.Location() != time.UTC || !now.Before(r.ValidUntil) || r.ValidUntil.After(v.ValidUntil) || r.ValidUntil.After(r.IssuedAt.Add(ApplicationRotationRequestLifetime)) {
		return fail()
	}
	o := v.Observation
	digest := maintenanceDigest(reviewRaw)
	binding := hostlock.ReviewBinding{Account: v.Account, Project: o.Resources.Project, Environment: v.Environment, WorkflowID: domain.ApplicationRotationWorkflowID, OperationID: v.OperationID, PlanID: "plan-" + digest[:16], ReviewSHA256: digest, ApprovalSHA256: r.ApprovalSHA256, AcquisitionSHA256: r.AcquisitionSHA256, AuthorizationValidUntil: v.ValidUntil}
	prior, err := hostlock.ParseHeld(r.Lock, o.Resources.Project, v.Environment, r.IssuedAt)
	if err != nil || !prior.MatchesReview(binding, now) || r.ValidUntil.After(prior.ValidUntil()) {
		return fail()
	}
	return ParsedApplicationRotationRequest{request: r, binding: binding, prior: prior, digest: maintenanceDigest(raw)}, nil
}

func (r ParsedApplicationRotationRequest) SHA256() string { return r.digest }
func (r ParsedApplicationRotationRequest) fresh(now time.Time) bool {
	return r.digest != "" && !now.Before(r.request.IssuedAt) && now.Before(r.request.ValidUntil) && r.prior.MatchesReview(r.binding, now)
}

// matchesHistory binds every reported original UUID to the independently pinned
// provisioning receipt. Current states remain reviewed expectations: mutation
// admission must read them again and reject intervening authorization changes.
func (r ParsedApplicationRotationRequest) matchesHistory(proof *SignedBootAuthorization, enrollment map[string]enrollmentFileRecord, h applicationAccessHistory) bool {
	if proof == nil || r.digest == "" || len(enrollment) != 7 {
		return false
	}
	v := r.request.Review
	o := v.Observation
	c := proof.Configuration()
	if v.ApplyOperationID != proof.grant.OperationID || v.Environment != c.Control.Environment || v.EnrollmentSHA256 != maintenanceDigest(enrollment["controller-enrollment.result.json"].data) || o.OriginalReceiptSHA256 != h.digest || !o.MatchesOriginal(proof, h.desired, h.receipt, v.CreatedAt.Add(-time.Minute), v.CreatedAt) {
		return false
	}
	for index, p := range h.desired.Profiles() {
		if p.Name != v.Profile {
			continue
		}
		if v.Secret != p.Secret {
			return false
		}
		pair := o.Pairs[index]
		idle := pair.ConnectionsB
		if v.StandbyUser == p.User {
			idle = pair.ConnectionsA
		}
		if idle.Active != 0 || idle.Idle != 0 {
			return false
		}
	}
	return true
}

// The host inspection brackets counts before its final user reads. Review
// comparison preserves that ordering and requires all samples to be fresh.
func rotationConnectionReview(c hostmongo.ApplicationConnections, user string, id hostmongo.Identity, userAt, observedAt time.Time) bool {
	return c.ReplicaSet == id.ReplicaSet && c.Node == id.MemberDNS && c.User == user && c.AuthDB == "admin" && c.Active >= 0 && c.Active <= 10000 && c.Idle >= 0 && c.Idle <= 10000 && c.Active+c.Idle <= 10000 && reportTime(c.StartedAt, observedAt.Add(-time.Minute), userAt.Add(time.Nanosecond), observedAt) && reportTime(c.ObservedAt, c.StartedAt, userAt.Add(time.Nanosecond), observedAt)
}

// This read-only check authenticates current cloud ownership and historical
// scope only. It does not prove current native host custody, protection, secret
// state or admin exclusion. Mutation admission must establish those separately.
func observeEnrolledApplicationRotation(ctx context.Context, root *os.Root, r ParsedApplicationRotationRequest, pin string, metadata, api *http.Client) (maintenanceLockObservation, error) {
	fail := func() (maintenanceLockObservation, error) {
		return maintenanceLockObservation{}, ErrApplicationRotationRequest
	}
	if ctx == nil || ctx.Err() != nil || !r.fresh(walltime.Now()) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.request.ValidUntil)
	defer cancel()
	proof, records, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil {
		return fail()
	}
	h, err := loadApplicationAccessHistory(root, proof, records, r.request.Review.Observation.OriginalReceiptSHA256, walltime.Now())
	if err != nil || !r.matchesHistory(proof, records, h) {
		return fail()
	}
	c := proof.Configuration()
	owner, err := observeMaintenanceLock(ctx, c.Control, c.Resources, r.binding, r.prior, r.request.LockGeneration, metadata, api)
	if err != nil || ctx.Err() != nil || !r.fresh(walltime.Now()) || h.revalidate(root) != nil || revalidateBootEnrollment(root, records) != nil || activation.revalidate(root) != nil {
		return fail()
	}
	if r.request.ValidUntil.Before(owner.validUntil) {
		owner.validUntil = r.request.ValidUntil
	}
	if !owner.fresh(c.Control, walltime.Now()) {
		return fail()
	}
	return owner, nil
}
