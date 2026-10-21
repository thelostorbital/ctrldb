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
)

var ErrApplicationRotationRequest = errors.New("application rotation request unavailable, expired or mismatched")

const MaxApplicationRotationRequestBytes = 128 << 10
const ApplicationRotationRequestLifetime = 2 * time.Minute

// ApplicationRotationReview identifies the original deployment and the one
// profile to rotate. Observation is review evidence, not a live database read.
// Protection and secret metadata must be independently refreshed by admission.
// This preparatory protocol neither publishes a secret nor authorizes retirement.
type ApplicationRotationReview struct {
	Schema                string                      `json:"schema"`
	Account               string                      `json:"account"`
	Environment           string                      `json:"environment"`
	OperationID           string                      `json:"operationId"`
	ApplyOperationID      string                      `json:"applyOperationId"`
	ApplyCompletionSHA256 string                      `json:"applyCompletionSHA256"`
	EnrollmentSHA256      string                      `json:"enrollmentSHA256"`
	Profile               string                      `json:"profile"`
	ActiveUser            string                      `json:"activeUser"`
	StandbyUser           string                      `json:"standbyUser"`
	Secret                string                      `json:"secret"`
	SecretMetadataSHA256  string                      `json:"secretMetadataSHA256"`
	ProtectionSHA256      string                      `json:"protectionSHA256"`
	Observation           ApplicationUsersObservation `json:"observation"`
	CreatedAt             time.Time                   `json:"createdAt"`
	ValidUntil            time.Time                   `json:"validUntil"`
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
	v := r.Review
	for _, hash := range []string{r.ApprovalSHA256, r.AcquisitionSHA256, v.ApplyCompletionSHA256, v.EnrollmentSHA256, v.SecretMetadataSHA256, v.ProtectionSHA256, v.Observation.AuthorizationSHA256, v.Observation.ConfigurationSHA256, v.Observation.OriginalReceiptSHA256} {
		if !hashPattern.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return fail()
		}
	}
	if v.Schema != "ApplicationRotationReviewV1" || !operationPattern.MatchString(v.OperationID) || !operationPattern.MatchString(v.ApplyOperationID) || v.OperationID == v.ApplyOperationID || !v.Observation.Resources.valid() || v.Profile == "" || len(v.Profile) > 31 || (v.ActiveUser != v.Profile+"-a" && v.ActiveUser != v.Profile+"-b") || (v.StandbyUser != v.Profile+"-a" && v.StandbyUser != v.Profile+"-b") || v.ActiveUser == v.StandbyUser || v.Secret != "projects/"+v.Observation.Resources.Project+"/secrets/ctrldb-"+v.Environment+"-app-"+v.Profile {
		return fail()
	}
	if v.CreatedAt.IsZero() || v.CreatedAt.Location() != time.UTC || v.ValidUntil.Location() != time.UTC || !v.CreatedAt.Before(v.ValidUntil) || v.ValidUntil.After(v.CreatedAt.Add(30*time.Minute)) || r.IssuedAt.Location() != time.UTC || r.IssuedAt.Before(v.CreatedAt) || now.Before(r.IssuedAt) || r.ValidUntil.Location() != time.UTC || !now.Before(r.ValidUntil) || r.ValidUntil.After(v.ValidUntil) || r.ValidUntil.After(r.IssuedAt.Add(ApplicationRotationRequestLifetime)) {
		return fail()
	}
	o := v.Observation
	if o.Schema != "HostApplicationUsersV1" || !reportTime(o.ObservedAt, v.CreatedAt.Add(-time.Minute), v.CreatedAt.Add(time.Nanosecond), v.CreatedAt) || o.ValidUntil.Location() != time.UTC || !v.CreatedAt.Before(o.ValidUntil) || o.ValidUntil.After(o.ObservedAt.Add(30*time.Second)) || len(o.Pairs) == 0 || len(o.Pairs) > 8 {
		return fail()
	}
	selected := 0
	names := map[string]bool{}
	for _, pair := range o.Pairs {
		if names[pair.Profile] {
			return fail()
		}
		names[pair.Profile] = true
		if pair.Profile != v.Profile {
			continue
		}
		selected++
		active, standby := pair.A, pair.B
		if v.ActiveUser == pair.B.User {
			active, standby = pair.B, pair.A
		}
		if active.User != v.ActiveUser || standby.User != v.StandbyUser || active.State != "active" || standby.State != "authorizationLocked" || active.UserID == standby.UserID {
			return fail()
		}
	}
	if selected != 1 {
		return fail()
	}
	reviewRaw, err := json.Marshal(v)
	if err != nil {
		return fail()
	}
	digest := maintenanceDigest(reviewRaw)
	binding := hostlock.ReviewBinding{Account: v.Account, Project: o.Resources.Project, Environment: v.Environment, WorkflowID: domain.ApplicationRotationWorkflowID, OperationID: v.OperationID, PlanID: "plan-" + digest[:16], ReviewSHA256: digest, ApprovalSHA256: r.ApprovalSHA256, AcquisitionSHA256: r.AcquisitionSHA256, AuthorizationValidUntil: v.ValidUntil}
	prior, err := hostlock.ParseHeld(r.Lock, o.Resources.Project, v.Environment, r.IssuedAt)
	if err != nil || !prior.MatchesReview(binding, now) || r.ValidUntil.After(prior.ValidUntil()) {
		return fail()
	}
	return ParsedApplicationRotationRequest{r, binding, prior, maintenanceDigest(raw)}, nil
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
	if v.ApplyOperationID != proof.grant.OperationID || v.Environment != c.Control.Environment || v.EnrollmentSHA256 != maintenanceDigest(enrollment["controller-enrollment.result.json"].data) || o.AuthorizationSHA256 != proof.SHA256() || o.Resources != c.Resources || o.ConfigurationSHA256 != h.desired.SHA256() || o.OriginalReceiptSHA256 != h.digest || len(o.Pairs) != len(h.receipt.Profiles) {
		return false
	}
	profiles := h.desired.Profiles()
	if len(profiles) != len(o.Pairs) {
		return false
	}
	for index, p := range profiles {
		pair, original := o.Pairs[index], h.receipt.Profiles[index]
		if pair.Profile != p.Name || pair.OriginalA != original.Identity || pair.OriginalB != original.Standby {
			return false
		}
		standby := p
		standby.User = p.StandbyUser
		if !applicationObservedPair(pair.A, pair.A, original.Identity, p, o.ObservedAt) || !applicationObservedPair(pair.B, pair.B, original.Standby, standby, o.ObservedAt) {
			return false
		}
		if p.Name == v.Profile {
			if v.Secret != p.Secret {
				return false
			}
			idle := pair.ConnectionsB
			if v.StandbyUser == p.User {
				idle = pair.ConnectionsA
			}
			if idle.Active != 0 || idle.Idle != 0 {
				return false
			}
		}
		if !rotationConnectionReview(pair.ConnectionsA, pair.A.User, hostmongo.Identity{ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS}, pair.A.ObservedAt, o.ObservedAt) || !rotationConnectionReview(pair.ConnectionsB, pair.B.User, hostmongo.Identity{ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS}, pair.B.ObservedAt, o.ObservedAt) {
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
	if ctx == nil || ctx.Err() != nil || !r.fresh(time.Now().UTC()) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.request.ValidUntil)
	defer cancel()
	proof, records, activation, err := loadActivatedBoot(root, pin, time.Now().UTC())
	if err != nil {
		return fail()
	}
	h, err := loadApplicationAccessHistory(root, proof, records, r.request.Review.Observation.OriginalReceiptSHA256, time.Now().UTC())
	if err != nil || !r.matchesHistory(proof, records, h) {
		return fail()
	}
	c := proof.Configuration()
	owner, err := observeMaintenanceLock(ctx, c.Control, c.Resources, r.binding, r.prior, r.request.LockGeneration, metadata, api)
	if err != nil || ctx.Err() != nil || !r.fresh(time.Now().UTC()) || h.revalidate(root) != nil || revalidateBootEnrollment(root, records) != nil || activation.revalidate(root) != nil {
		return fail()
	}
	if r.request.ValidUntil.Before(owner.validUntil) {
		owner.validUntil = r.request.ValidUntil
	}
	if !owner.fresh(c.Control, time.Now().UTC()) {
		return fail()
	}
	return owner, nil
}
