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

// ApplicationRotationRetirement is a requested transition, never authority.
// Both original slots must currently be active. Later reaper execution uses
// separate durable delegation and cannot replay this scheduling operation.
type ApplicationRotationRetirement struct {
	OperationID string               `json:"operationId"`
	Users       []ApplicationUser    `json:"users"`
	Old         ApplicationUser      `json:"old"`
	New         ApplicationUser      `json:"new"`
	OldBefore   ApplicationUserState `json:"oldBefore"`
	NewBefore   ApplicationUserState `json:"newBefore"`
	Mode        string               `json:"mode"`
	GraceHours  int                  `json:"graceHours"`
	AllowIdle   bool                 `json:"allowIdle"`
}

type ApplicationRotationRetirementIntent struct {
	OperationID            string                            `json:"operationId"`
	ConfigurationSHA256    string                            `json:"configurationSHA256"`
	ReplicaSet             string                            `json:"replicaSet"`
	MemberDNS              string                            `json:"memberDNS"`
	Mode                   string                            `json:"mode"`
	LockAfter              time.Time                         `json:"lockAfter"`
	Old                    ApplicationUserState              `json:"old"`
	New                    ApplicationUserState              `json:"new"`
	OldConnections         ApplicationConnections            `json:"oldConnections"`
	NewConnections         ApplicationConnections            `json:"newConnections"`
	AdministrativeBoundary ApplicationAdministrativeBoundary `json:"administrativeBoundary"`
	StartedAt              time.Time                         `json:"startedAt"`
}

// ApplicationRotationRetired distinguishes scheduling from authorization lock.
// It does not prove password revocation, secret disablement or completed rotation.
type ApplicationRotationRetired struct {
	Intent    ApplicationRotationRetirementIntent `json:"intent"`
	Old       ApplicationUserState                `json:"old"`
	New       ApplicationUserState                `json:"new"`
	PostWrite ApplicationRotationPostWrite        `json:"postWrite"`
}

// ApplicationRotationRetirementAuthority must retain exclusive operation/host
// custody and bind fresh handover, both provider versions, PITR protection and
// the complete reviewed policy. Before must durably record and consume intent.
// For after-grace it must also verify durable reaper delegation and readiness;
// this package does not install a reaper or extend interactive approval expiry.
// updateUser has no UUID compare-and-swap: the retained authority must exclude
// other supported administrative writers. Inventory reads alone do not provide
// that exclusion, and trusted host root remains outside this guarantee.
// Ambiguous writes must never be retried or automatically compensated.
type ApplicationRotationRetirementAuthority interface {
	BeforeApplicationRotationRetirement(context.Context, ApplicationRotationRetirementIntent) error
	RevalidateApplicationRotationRetirement(context.Context, ApplicationRotationRetirementIntent) error
	RecordApplicationRotationRetired(context.Context, ApplicationRotationRetired) error
}

func (p ApplicationRotationRetirement) valid(now time.Time) bool {
	if !validApplicationRotationOperation(p.OperationID) || p.OperationID == p.Old.OperationID || !validAdministrativeUsers(p.Old.OperationID, p.Users) || !p.Old.valid() || !p.New.valid() || p.Old.Name == p.New.Name || p.Old.Role != p.New.Role || !slices.Equal(p.Old.Databases, p.New.Databases) || !slices.IsSorted(p.Old.Databases) {
		return false
	}
	if (p.Mode != "after-grace" || p.GraceHours != 24) && (p.Mode != "lock-now" || p.GraceHours != 0) {
		return false
	}
	for _, target := range []ApplicationUser{p.Old, p.New} {
		found := false
		for _, u := range p.Users {
			if u.Name == target.Name && u.Role == target.Role && u.OperationID == target.OperationID && slices.Equal(u.Databases, target.Databases) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return p.Old.Name[:len(p.Old.Name)-2] == p.New.Name[:len(p.New.Name)-2] && freshApplicationUserState(p.OldBefore, p.Old, "active", now) && freshApplicationUserState(p.NewBefore, p.New, "active", now) && p.OldBefore.UserID != p.NewBefore.UserID
}

// RetireApplicationRotation performs one majority updateUser over loopback TLS.
// Grace mode only records the deadline; immediate mode also removes old roles.
// Neither mode changes passwords, the new user, or any Secret Manager version.
func RetireApplicationRotation(ctx context.Context, id Identity, ca []byte, password host.Secret, desired ApplicationRotationRetirement, authority ApplicationRotationRetirementAuthority) (result ApplicationRotationRetired, err error) {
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
			result, err = ApplicationRotationRetired{}, errApplicationAccess
		}
	}()
	return retireApplicationRotation(ctx, client.Database("admin"), id, desired, authority)
}

func retireApplicationRotation(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationRotationRetirement, authority ApplicationRotationRetirementAuthority) (ApplicationRotationRetired, error) {
	fail := func() (ApplicationRotationRetired, error) { return ApplicationRotationRetired{}, errApplicationAccess }
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || authority == nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	desired.Users = slices.Clone(desired.Users)
	for i := range desired.Users {
		desired.Users[i].Databases = slices.Clone(desired.Users[i].Databases)
	}
	desired.Old.Databases = slices.Clone(desired.Old.Databases)
	desired.New.Databases = slices.Clone(desired.New.Databases)
	raw, err := json.Marshal(desired)
	if err != nil {
		return fail()
	}
	digest := sha256.Sum256(raw)
	old, next, oldConnections, newConnections, err := observeRotationRetirement(ctx, admin, id, desired)
	if err != nil {
		return fail()
	}
	boundary, err := observeApplicationAdministrativeBoundary(ctx, admin, id, desired.Old.OperationID, desired.Users)
	if err != nil {
		return fail()
	}
	started := walltime.Now()
	lockAfter := started.Truncate(time.Millisecond).Add(time.Duration(desired.GraceHours) * time.Hour)
	intent := ApplicationRotationRetirementIntent{desired.OperationID, hex.EncodeToString(digest[:]), id.ReplicaSet, id.MemberDNS, desired.Mode, lockAfter, old, next, oldConnections, newConnections, boundary, started}
	if authority.BeforeApplicationRotationRetirement(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	old, next, _, _, err = observeRotationRetirement(ctx, admin, id, desired)
	if err != nil || !sameApplicationUserState(old, intent.Old) || !sameApplicationUserState(next, intent.New) || authority.RevalidateApplicationRotationRetirement(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	afterBoundary, err := observeApplicationAdministrativeBoundary(ctx, admin, id, desired.Old.OperationID, desired.Users)
	if err != nil || afterBoundary.InventorySHA256 != boundary.InventorySHA256 {
		return fail()
	}
	// Inventory reads can take time. Refresh both slots and consumer counts
	// again after them, before the final authority check and one write.
	old, next, _, _, err = observeRotationRetirement(ctx, admin, id, desired)
	if err != nil || !sameApplicationUserState(old, intent.Old) || !sameApplicationUserState(next, intent.New) || authority.RevalidateApplicationRotationRetirement(ctx, intent) != nil || ctx.Err() != nil || !walltime.Now().Before(boundary.ValidUntil) {
		return fail()
	}
	// updateUser replaces customData. Preserve the provisioning owner explicitly.
	// https://www.mongodb.com/docs/v8.0/reference/command/updateuser/
	command := bson.D{{Key: "updateUser", Value: desired.Old.Name}, {Key: "customData", Value: bson.D{{Key: "ctrldbOperation", Value: desired.Old.OperationID}, {Key: "ctrldbRotation", Value: desired.OperationID}, {Key: "lockAfter", Value: bson.NewDateTimeFromTime(lockAfter)}}}}
	if desired.Mode == "lock-now" {
		command = append(command, bson.E{Key: "roles", Value: bson.A{}})
	}
	command = append(command, bson.E{Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}})
	reply, err := pbmCommand(ctx, admin, command)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	ack, err := document(reply, "ok $clusterTime operationTime")
	if err != nil || !number(ack["ok"], 1) || authority.RevalidateApplicationRotationRetirement(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	old, err = observeApplicationRetirementUser(ctx, admin, ApplicationRetirementUser{desired.Old, desired.OperationID, lockAfter})
	want := "active"
	if desired.Mode == "lock-now" {
		want = "authorizationLocked"
	}
	if err != nil || old.State != want || old.UserID != intent.Old.UserID {
		return fail()
	}
	next, err = observeApplicationUser(ctx, admin, desired.New)
	if err != nil || !sameApplicationUserState(next, intent.New) {
		return fail()
	}
	postWrite, err := observeApplicationRotationPostWrite(ctx, admin, id, desired.Old.Name, desired.New.Name)
	if err != nil {
		return fail()
	}
	result := ApplicationRotationRetired{Intent: intent, Old: old, New: next, PostWrite: postWrite}
	if !result.PostWriteMatches(id, desired.AllowIdle, walltime.Now()) {
		return fail()
	}
	if authority.RevalidateApplicationRotationRetirement(ctx, intent) != nil || ctx.Err() != nil || authority.RecordApplicationRotationRetired(ctx, result) != nil || ctx.Err() != nil {
		return fail()
	}
	return result, nil
}

func observeRotationRetirement(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationRotationRetirement) (ApplicationUserState, ApplicationUserState, ApplicationConnections, ApplicationConnections, error) {
	fail := func() (ApplicationUserState, ApplicationUserState, ApplicationConnections, ApplicationConnections, error) {
		return ApplicationUserState{}, ApplicationUserState{}, ApplicationConnections{}, ApplicationConnections{}, errApplicationAccess
	}
	if ctx.Err() != nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	old, err := observeApplicationUser(ctx, admin, desired.Old)
	if err != nil || !sameApplicationUserState(old, desired.OldBefore) {
		return fail()
	}
	next, err := observeApplicationUser(ctx, admin, desired.New)
	if err != nil || !sameApplicationUserState(next, desired.NewBefore) {
		return fail()
	}
	oldConnections, err := observeApplicationConnections(ctx, admin, id, desired.Old.Name)
	if err != nil || oldConnections.Active != 0 || oldConnections.Idle != 0 {
		return fail()
	}
	newConnections, err := observeApplicationConnections(ctx, admin, id, desired.New.Name)
	if err != nil || newConnections.Active+newConnections.Idle == 0 && !desired.AllowIdle {
		return fail()
	}
	return old, next, oldConnections, newConnections, nil
}
