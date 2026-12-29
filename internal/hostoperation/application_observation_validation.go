// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// MatchesOriginal validates a complete fresh observation against independently
// checked original custody. It does not authenticate a caller-supplied receipt
// or authorize rotation. started bounds the inspection's earliest sample.
func (o ApplicationUsersObservation) MatchesOriginal(proof *SignedBootAuthorization, desired host.AccessConfiguration, original AccessReceipt, started, now time.Time) bool {
	if proof == nil || started.IsZero() || started.Location() != time.UTC || now.IsZero() || now.Location() != time.UTC || now.Before(started) {
		return false
	}
	c := proof.Configuration()
	raw, err := json.Marshal(original)
	profiles := desired.Profiles()
	if err != nil || original.Schema != "HostAccessWriteV3" || !original.Complete || original.ClaimSHA256 != proof.grant.ClaimSHA256 || original.ConfigurationSHA256 != desired.SHA256() || desired.ManifestRevision() != c.ManifestSHA256 || len(profiles) == 0 || len(profiles) > 8 || len(original.Profiles) != len(profiles) || len(o.Pairs) != len(profiles) || o.Schema != "HostApplicationUsersV1" || o.AuthorizationSHA256 != proof.SHA256() || o.ConfigurationSHA256 != desired.SHA256() || o.OriginalReceiptSHA256 != maintenanceDigest(raw) || o.Resources != c.Resources || !reportTime(o.ObservedAt, started, now.Add(time.Nanosecond), now) || o.ValidUntil.Location() != time.UTC || !now.Before(o.ValidUntil) || o.ValidUntil.After(o.ObservedAt.Add(30*time.Second)) {
		return false
	}
	ids := map[string]bool{}
	for i, p := range profiles {
		pair, r := o.Pairs[i], original.Profiles[i]
		if r.Profile != p.Name || r.User != p.User || !r.Created || pair.Profile != p.Name || pair.OriginalA != r.Identity || pair.OriginalB != r.Standby || r.Identity.OperationID != proof.grant.OperationID || r.Standby.OperationID != proof.grant.OperationID || r.Identity.State != "active" || r.Standby.State != "authorizationLocked" {
			return false
		}
		standby := p
		standby.User = p.StandbyUser
		if !applicationObservedPair(pair.A, pair.A, r.Identity, p, o.ObservedAt) || !applicationObservedPair(pair.B, pair.B, r.Standby, standby, o.ObservedAt) || pair.A.ObservedAt.Before(started) || pair.B.ObservedAt.Before(pair.A.ObservedAt) || ids[pair.A.UserID] || ids[pair.B.UserID] || pair.A.UserID == pair.B.UserID {
			return false
		}
		ids[pair.A.UserID], ids[pair.B.UserID] = true, true
		id := hostmongo.Identity{ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS}
		if !rotationConnectionReview(pair.ConnectionsA, p.User, id, pair.A.ObservedAt, o.ObservedAt) || !rotationConnectionReview(pair.ConnectionsB, p.StandbyUser, id, pair.B.ObservedAt, o.ObservedAt) || pair.ConnectionsA.StartedAt.Before(started) || pair.ConnectionsB.StartedAt.Before(pair.ConnectionsA.ObservedAt) || pair.ConnectionsB.ObservedAt.After(pair.A.ObservedAt) || o.ValidUntil.After(pair.ConnectionsA.StartedAt.Add(time.Minute)) {
			return false
		}
	}
	return true
}
