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

// ApplicationRotationPreparation names the two previously observed, owned
// slots and the complete enrolled application-user inventory. Missing standby
// users require a separate reviewed creation operation.
// This input alone grants no authority and contains no password.
type ApplicationRotationPreparation struct {
	OperationID   string               `json:"operationId"`
	Users         []ApplicationUser    `json:"users"`
	Active        ApplicationUser      `json:"active"`
	Standby       ApplicationUser      `json:"standby"`
	ActiveBefore  ApplicationUserState `json:"activeBefore"`
	StandbyBefore ApplicationUserState `json:"standbyBefore"`
}

type ApplicationRotationPrepareIntent struct {
	OperationID            string                            `json:"operationId"`
	ConfigurationSHA256    string                            `json:"configurationSHA256"`
	ReplicaSet             string                            `json:"replicaSet"`
	MemberDNS              string                            `json:"memberDNS"`
	Active                 ApplicationUserState              `json:"active"`
	Standby                ApplicationUserState              `json:"standby"`
	CredentialSHA256       string                            `json:"credentialSHA256"`
	StartedAt              time.Time                         `json:"startedAt"`
	AdministrativeBoundary ApplicationAdministrativeBoundary `json:"administrativeBoundary"`
}

// ApplicationRotationPrepared proves only the acknowledged user update and
// scoped authorization readback. The caller must separately prove the new
// credential, publish its secret, restart consumers, and retire the old slot.
type ApplicationRotationPrepared struct {
	Intent  ApplicationRotationPrepareIntent `json:"intent"`
	Standby ApplicationUserState             `json:"standby"`
}

// ApplicationRotationPrepareAuthority must bind the reviewed configuration,
// original enrollment/native host custody, fresh PBM/PITR protection, current
// secret metadata, and continuous exclusive operation ownership. Before must
// durably record and consume the exact intent before returning success. Losing
// an acknowledgement never permits retry, compensation or takeover; the intent
// remains unresolved. Implementations must also exclude concurrent supported admin writes:
// MongoDB updateUser has no compare-and-swap predicate for userId. The retained
// operation/host gate and pinned runtime provide that exclusion; inventory
// snapshots do not. Trusted host root can bypass the gates (accepted T-32
// residual), so this interface must not claim isolation from arbitrary root.
type ApplicationRotationPrepareAuthority interface {
	BeforeApplicationRotationPrepare(context.Context, ApplicationRotationPrepareIntent) error
	RevalidateApplicationRotationPrepare(context.Context, ApplicationRotationPrepareIntent) error
	RecordApplicationRotationPrepared(context.Context, ApplicationRotationPrepared) error
}

// PrepareApplicationRotation updates only an existing, unused, authorization-
// locked standby slot. It uses the enrolled PBM credential over loopback TLS,
// performs one majority updateUser, and never changes the old active slot.
func PrepareApplicationRotation(ctx context.Context, id Identity, ca []byte, password host.Secret, desired ApplicationRotationPreparation, replacement host.Secret, authority ApplicationRotationPrepareAuthority) (result ApplicationRotationPrepared, err error) {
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
			result, err = ApplicationRotationPrepared{}, errApplicationAccess
		}
	}()
	return prepareApplicationRotation(ctx, client.Database("admin"), id, desired, replacement, authority)
}

func (p ApplicationRotationPreparation) valid(now time.Time) bool {
	if !validApplicationRotationOperation(p.OperationID) || !validAdministrativeUsers(p.Active.OperationID, p.Users) || !p.Active.valid() || !p.Standby.valid() || p.Active.Name == p.Standby.Name || p.Active.Role != p.Standby.Role || !slices.Equal(p.Active.Databases, p.Standby.Databases) || !slices.IsSorted(p.Active.Databases) {
		return false
	}
	for _, target := range []ApplicationUser{p.Active, p.Standby} {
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
	activeBase := p.Active.Name[:len(p.Active.Name)-2]
	standbyBase := p.Standby.Name[:len(p.Standby.Name)-2]
	return activeBase == standbyBase && freshApplicationUserState(p.ActiveBefore, p.Active, "active", now) && freshApplicationUserState(p.StandbyBefore, p.Standby, "authorizationLocked", now) && p.ActiveBefore.UserID != p.StandbyBefore.UserID
}
func validApplicationRotationOperation(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		allowed := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !allowed {
			return false
		}
	}
	return true
}
func freshApplicationUserState(state ApplicationUserState, expected ApplicationUser, mode string, now time.Time) bool {
	uuid, uuidErr := hex.DecodeString(state.UserID)
	digest, digestErr := hex.DecodeString(state.DocumentSHA256)
	return state.User == expected.Name && state.AuthDB == "admin" && state.OperationID == expected.OperationID && state.State == mode && uuidErr == nil && len(uuid) == 16 && !slices.Equal(uuid, make([]byte, 16)) && hex.EncodeToString(uuid) == state.UserID && digestErr == nil && len(digest) == 32 && hex.EncodeToString(digest) == state.DocumentSHA256 && !now.IsZero() && !state.ObservedAt.IsZero() && state.ObservedAt.Location() == time.UTC && !state.ObservedAt.After(now) && now.Sub(state.ObservedAt) <= 60*time.Second
}
func sameApplicationUserState(left, right ApplicationUserState) bool {
	return left.User == right.User && left.AuthDB == right.AuthDB && left.UserID == right.UserID && left.OperationID == right.OperationID && left.State == right.State && left.DocumentSHA256 == right.DocumentSHA256
}

func prepareApplicationRotation(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationRotationPreparation, replacement host.Secret, authority ApplicationRotationPrepareAuthority) (ApplicationRotationPrepared, error) {
	fail := func() (ApplicationRotationPrepared, error) {
		return ApplicationRotationPrepared{}, errApplicationAccess
	}
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || authority == nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	desired.Users = slices.Clone(desired.Users)
	for i := range desired.Users {
		desired.Users[i].Databases = slices.Clone(desired.Users[i].Databases)
	}
	desired.Active.Databases = slices.Clone(desired.Active.Databases)
	desired.Standby.Databases = slices.Clone(desired.Standby.Databases)
	value := replacement.CopyBytes()
	defer clear(value)
	if _, err := host.DatabasePasswordFromBytes(value); err != nil {
		return fail()
	}
	original, err := json.Marshal(desired)
	if err != nil {
		return fail()
	}
	configSHA := sha256.Sum256(original)
	credentialSHA := sha256.Sum256(value)
	active, standby, err := observeRotationPreparation(ctx, admin, id, desired)
	if err != nil {
		return fail()
	}
	boundary, err := observeApplicationAdministrativeBoundary(ctx, admin, id, desired.Active.OperationID, desired.Users)
	if err != nil {
		return fail()
	}
	intent := ApplicationRotationPrepareIntent{desired.OperationID, hex.EncodeToString(configSHA[:]), id.ReplicaSet, id.MemberDNS, active, standby, hex.EncodeToString(credentialSHA[:]), walltime.Now(), boundary}
	if authority.BeforeApplicationRotationPrepare(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	// Re-read both UUIDs, ownership, exact authorization documents and standby
	// connections after durable admission. The retained authority excludes other
	// administrative writers through the subsequent non-conditional command.
	active, standby, err = observeRotationPreparation(ctx, admin, id, desired)
	if err != nil || !sameApplicationUserState(active, intent.Active) || !sameApplicationUserState(standby, intent.Standby) || authority.RevalidateApplicationRotationPrepare(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	// The inventory is refreshed after durable admission. It complements the
	// retained administrative exclusion; it cannot lock out a trusted host root.
	afterBoundary, err := observeApplicationAdministrativeBoundary(ctx, admin, id, desired.Active.OperationID, desired.Users)
	if err != nil || afterBoundary.InventorySHA256 != boundary.InventorySHA256 || authority.RevalidateApplicationRotationPrepare(ctx, intent) != nil || ctx.Err() != nil || !walltime.Now().Before(boundary.ValidUntil) {
		return fail()
	}
	roles := bson.A{}
	for _, database := range desired.Standby.Databases {
		roles = append(roles, bson.D{{Key: "role", Value: desired.Standby.Role}, {Key: "db", Value: database}})
	}
	// https://www.mongodb.com/docs/v8.0/reference/command/updateuser/
	command := bson.D{{Key: "updateUser", Value: desired.Standby.Name}, {Key: "pwd", Value: string(value)},
		{Key: "roles", Value: roles}, {Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}},
		{Key: "authenticationRestrictions", Value: bson.A{}},
		{Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
	raw, err := pbmCommand(ctx, admin, command)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	acknowledgement, err := document(raw, "ok $clusterTime operationTime")
	if err != nil || !number(acknowledgement["ok"], 1) || authority.RevalidateApplicationRotationPrepare(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	after, err := observeApplicationUser(ctx, admin, desired.Standby)
	if err != nil || after.State != "active" || after.UserID != intent.Standby.UserID {
		return fail()
	}
	unchanged, err := observeApplicationUser(ctx, admin, desired.Active)
	if err != nil || !sameApplicationUserState(unchanged, intent.Active) {
		return fail()
	}
	result := ApplicationRotationPrepared{intent, after}
	if authority.RevalidateApplicationRotationPrepare(ctx, intent) != nil || ctx.Err() != nil || authority.RecordApplicationRotationPrepared(ctx, result) != nil || ctx.Err() != nil {
		return fail()
	}
	return result, nil
}

func observeRotationPreparation(ctx context.Context, admin *mongo.Database, id Identity, desired ApplicationRotationPreparation) (ApplicationUserState, ApplicationUserState, error) {
	fail := func() (ApplicationUserState, ApplicationUserState, error) {
		return ApplicationUserState{}, ApplicationUserState{}, errApplicationAccess
	}
	if ctx.Err() != nil || !desired.valid(walltime.Now()) {
		return fail()
	}
	active, err := observeApplicationUser(ctx, admin, desired.Active)
	if err != nil || !sameApplicationUserState(active, desired.ActiveBefore) {
		return fail()
	}
	standby, err := observeApplicationUser(ctx, admin, desired.Standby)
	if err != nil || !sameApplicationUserState(standby, desired.StandbyBefore) {
		return fail()
	}
	connections, err := observeApplicationConnections(ctx, admin, id, desired.Standby.Name)
	if err != nil || connections.Active != 0 || connections.Idle != 0 || connections.User != desired.Standby.Name || connections.AuthDB != "admin" {
		return fail()
	}
	return active, standby, nil
}
