// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ApplicationGraceReap is an exact requested transition, not reaper authority.
// OldBefore includes the scheduled retirement metadata in its document digest.
type ApplicationGraceReap struct {
	Users     []ApplicationUser         `json:"users"`
	Old       ApplicationRetirementUser `json:"old"`
	New       ApplicationUser           `json:"new"`
	OldBefore ApplicationUserState      `json:"oldBefore"`
	NewBefore ApplicationUserState      `json:"newBefore"`
}

type ApplicationGraceReapIntent struct {
	ConfigurationSHA256    string                            `json:"configurationSHA256"`
	ReplicaSet             string                            `json:"replicaSet"`
	MemberDNS              string                            `json:"memberDNS"`
	RotationOperationID    string                            `json:"rotationOperationId"`
	LockAfter              time.Time                         `json:"lockAfter"`
	Old                    ApplicationUserState              `json:"old"`
	New                    ApplicationUserState              `json:"new"`
	OldConnections         ApplicationConnections            `json:"oldConnections"`
	AdministrativeBoundary ApplicationAdministrativeBoundary `json:"administrativeBoundary"`
	StartedAt              time.Time                         `json:"startedAt"`
}

type ApplicationGraceReaped struct {
	Intent ApplicationGraceReapIntent `json:"intent"`
	Old    ApplicationUserState       `json:"old"`
	New    ApplicationUserState       `json:"new"`
}

// ApplicationGraceReapAuthority requires independently authenticated durable
// delegation for this exact slot/UUID/rotation/deadline and original host, plus
// retained native/admin exclusion. Interactive approval expiry is never extended.
// Observe must durably record EVERY supplied observation, including nonzero
// connections, and refuse if that user was observed connected in the preceding
// five minutes or the history is missing, stale or uncertain. Such refusal must
// publish stale_credential_in_use through the concrete executor when appropriate.
// Before binds the desired configuration, both slot UUIDs and complete inventory,
// and records and consumes a durable intent; Revalidate checks that same
// delegation, recent-use history and retained custody. Journals cannot authorize
// retry of an ambiguous write. This interface alone installs no timer/delegation.
type ApplicationGraceReapAuthority interface {
	ObserveApplicationGraceConnections(context.Context, ApplicationConnections) error
	BeforeApplicationGraceReap(context.Context, ApplicationGraceReapIntent) error
	RevalidateApplicationGraceReap(context.Context, ApplicationGraceReapIntent) error
	RecordApplicationGraceReaped(context.Context, ApplicationGraceReaped) error
}

func (p ApplicationGraceReap) valid(now time.Time) bool {
	paired := ApplicationRotationRetirement{OperationID: p.Old.RotationOperationID, Users: p.Users, Old: p.Old.User, New: p.New, OldBefore: p.OldBefore, NewBefore: p.NewBefore, Mode: "after-grace", GraceHours: 24}
	return p.Old.valid() && p.Old.LockAfter.Before(now) && paired.valid(now)
}

// ReapApplicationGrace performs one majority roles-only update over loopback
// TLS. Passwords and retirement metadata are unchanged; exact metadata and UUIDs
// are read before and after. It never retries or compensates an ambiguous write.
func ReapApplicationGrace(ctx context.Context, id Identity, ca []byte, password host.Secret, desired ApplicationGraceReap, authority ApplicationGraceReapAuthority) (result ApplicationGraceReaped, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || !desired.valid(walltime.Now()) {
		return result, errApplicationAccess
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errApplicationAccess
	}
	defer func() {
		if closeClient() != nil {
			result, err = ApplicationGraceReaped{}, errApplicationAccess
		}
	}()
	return reapApplicationGrace(ctx, client.Database("admin"), id, desired, authority)
}

func reapApplicationGrace(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationGraceReap, authority ApplicationGraceReapAuthority) (ApplicationGraceReaped, error) {
	fail := func() (ApplicationGraceReaped, error) { return ApplicationGraceReaped{}, errApplicationAccess }
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || authority == nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	desired.Users = slices.Clone(desired.Users)
	for i := range desired.Users {
		desired.Users[i].Databases = slices.Clone(desired.Users[i].Databases)
	}
	desired.Old.User.Databases = slices.Clone(desired.Old.User.Databases)
	desired.New.Databases = slices.Clone(desired.New.Databases)
	raw, err := json.Marshal(desired)
	if err != nil {
		return fail()
	}
	digest := sha256.Sum256(raw)
	old, next, connections, err := observeGraceReap(ctx, admin, id, desired, authority)
	if err != nil {
		return fail()
	}
	boundary, err := observeApplicationBoundaryWithRetirements(ctx, admin, id, desired.Old.User.OperationID, desired.Users, []ApplicationRetirementUser{desired.Old})
	if err != nil {
		return fail()
	}
	i := ApplicationGraceReapIntent{hex.EncodeToString(digest[:]), id.ReplicaSet, id.MemberDNS, desired.Old.RotationOperationID, desired.Old.LockAfter, old, next, connections, boundary, walltime.Now()}
	if authority.BeforeApplicationGraceReap(ctx, i) != nil || ctx.Err() != nil {
		return fail()
	}
	old, next, _, err = observeGraceReap(ctx, admin, id, desired, authority)
	if err != nil || !sameApplicationUserState(old, i.Old) || !sameApplicationUserState(next, i.New) || authority.RevalidateApplicationGraceReap(ctx, i) != nil || ctx.Err() != nil {
		return fail()
	}
	after, err := observeApplicationBoundaryWithRetirements(ctx, admin, id, desired.Old.User.OperationID, desired.Users, []ApplicationRetirementUser{desired.Old})
	if err != nil || after.InventorySHA256 != boundary.InventorySHA256 {
		return fail()
	}
	old, next, _, err = observeGraceReap(ctx, admin, id, desired, authority)
	if err != nil || !sameApplicationUserState(old, i.Old) || !sameApplicationUserState(next, i.New) || authority.RevalidateApplicationGraceReap(ctx, i) != nil || ctx.Err() != nil || !walltime.Now().Before(boundary.ValidUntil) {
		return fail()
	}
	command := bson.D{{Key: "updateUser", Value: desired.Old.User.Name}, {Key: "roles", Value: bson.A{}}, {Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
	reply, err := pbmCommand(ctx, admin, command)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	ack, err := document(reply, "ok $clusterTime operationTime")
	if err != nil || !number(ack["ok"], 1) || authority.RevalidateApplicationGraceReap(ctx, i) != nil || ctx.Err() != nil {
		return fail()
	}
	old, err = observeApplicationRetirementUser(ctx, admin, desired.Old)
	if err != nil || old.State != "authorizationLocked" || old.UserID != i.Old.UserID {
		return fail()
	}
	next, err = observeApplicationUser(ctx, admin, desired.New)
	if err != nil || !sameApplicationUserState(next, i.New) {
		return fail()
	}
	connections, err = observeApplicationConnections(ctx, admin, id, desired.Old.User.Name)
	if err != nil || authority.ObserveApplicationGraceConnections(ctx, connections) != nil || connections.Active != 0 || connections.Idle != 0 || ctx.Err() != nil {
		return fail()
	}
	result := ApplicationGraceReaped{i, old, next}
	if authority.RevalidateApplicationGraceReap(ctx, i) != nil || ctx.Err() != nil || authority.RecordApplicationGraceReaped(ctx, result) != nil || ctx.Err() != nil {
		return fail()
	}
	return result, nil
}

func observeGraceReap(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationGraceReap, authority ApplicationGraceReapAuthority) (ApplicationUserState, ApplicationUserState, ApplicationConnections, error) {
	fail := func() (ApplicationUserState, ApplicationUserState, ApplicationConnections, error) {
		return ApplicationUserState{}, ApplicationUserState{}, ApplicationConnections{}, errApplicationAccess
	}
	if ctx.Err() != nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	old, err := observeApplicationRetirementUser(ctx, admin, desired.Old)
	if err != nil || !sameApplicationUserState(old, desired.OldBefore) {
		return fail()
	}
	next, err := observeApplicationUser(ctx, admin, desired.New)
	if err != nil || !sameApplicationUserState(next, desired.NewBefore) {
		return fail()
	}
	c, err := observeApplicationConnections(ctx, admin, id, desired.Old.User.Name)
	if err != nil || authority.ObserveApplicationGraceConnections(ctx, c) != nil || c.Active != 0 || c.Idle != 0 || ctx.Err() != nil {
		return fail()
	}
	return old, next, c, nil
}
