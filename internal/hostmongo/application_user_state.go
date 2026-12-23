// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ApplicationUserState describes authorization only. Empty roles do not prove
// password revocation or termination of existing connections. No credential or
// server-returned query text is retained.
type ApplicationUserState struct {
	User           string    `json:"user"`
	AuthDB         string    `json:"authDB"`
	UserID         string    `json:"userId"`
	OperationID    string    `json:"operationId"`
	State          string    `json:"state"`
	DocumentSHA256 string    `json:"documentSHA256"`
	ObservedAt     time.Time `json:"observedAt"`
}

// ObserveApplicationUser inspects one expected owned application slot using
// the PBM credential over the fixed loopback TLS endpoint. Missing users are
// explicitly absent; unexpected ownership, roles or restrictions are errors.
func ObserveApplicationUser(ctx context.Context, id Identity, ca []byte, password host.Secret, expected ApplicationUser) (result ApplicationUserState, err error) {
	if ctx == nil || ctx.Err() != nil || !expected.valid() {
		return result, errApplicationAccess
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errApplicationAccess
	}
	defer func() {
		if closeClient() != nil {
			result, err = ApplicationUserState{}, errApplicationAccess
		}
	}()
	return observeApplicationUser(ctx, client.Database("admin"), expected)
}

func applicationUserInfoCommand(name string) bson.D {
	// https://www.mongodb.com/docs/v8.0/reference/command/usersinfo/
	// Restrictions must be requested to detect drift. Never request hashes.
	return bson.D{{Key: "usersInfo", Value: bson.D{{Key: "user", Value: name}, {Key: "db", Value: "admin"}}},
		{Key: "showCredentials", Value: false}, {Key: "showCustomData", Value: true},
		{Key: "showPrivileges", Value: true}, {Key: "showAuthenticationRestrictions", Value: true}}
}

func observeApplicationUser(ctx context.Context, admin *mongo.Database, expected ApplicationUser) (ApplicationUserState, error) {
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !expected.valid() {
		return ApplicationUserState{}, errApplicationAccess
	}
	raw, err := pbmCommand(ctx, admin, applicationUserInfoCommand(expected.Name))
	if err != nil || ctx.Err() != nil {
		return ApplicationUserState{}, errApplicationAccess
	}
	return parseApplicationUserState(raw, expected, walltime.Now())
}

func parseApplicationUserState(raw bson.Raw, expected ApplicationUser, now time.Time) (ApplicationUserState, error) {
	return parseApplicationUserStateWithCustom(raw, expected, now, func(value bson.RawValue) bool {
		custom, err := subdocument(value, "ctrldbOperation")
		return err == nil && len(custom) == 1 && textIs(custom["ctrldbOperation"], expected.OperationID)
	})
}

// Only the separate retirement reader accepts the closed retirement metadata
// shape. Ordinary provisioning and preparation reads retain their strict shape.
func parseApplicationUserStateWithCustom(raw bson.Raw, expected ApplicationUser, now time.Time, customMatches func(bson.RawValue) bool) (ApplicationUserState, error) {
	fail := func() (ApplicationUserState, error) { return ApplicationUserState{}, errApplicationAccess }
	if !expected.valid() || now.IsZero() || now.Location() != time.UTC || customMatches == nil {
		return fail()
	}
	fields, err := documentLimits(raw, "users ok $clusterTime operationTime", 256<<10, 1024)
	if err != nil || !number(fields["ok"], 1) {
		return fail()
	}
	array, ok := fields["users"].ArrayOK()
	if !ok {
		return fail()
	}
	users, err := array.Values()
	if err != nil || len(users) > 1 {
		return fail()
	}
	result := ApplicationUserState{User: expected.Name, AuthDB: "admin", OperationID: expected.OperationID, State: "absent", ObservedAt: now}
	if len(users) == 0 {
		return result, nil
	}
	user, ok := users[0].DocumentOK()
	if !ok {
		return fail()
	}
	fields, err = documentLimits(user, "_id userId user db mechanisms customData roles inheritedRoles inheritedPrivileges inheritedAuthenticationRestrictions authenticationRestrictions", 256<<10, 1024)
	if err != nil || !textIs(fields["_id"], "admin."+expected.Name) || !textIs(fields["user"], expected.Name) || !textIs(fields["db"], "admin") {
		return fail()
	}
	subtype, uuid, ok := fields["userId"].BinaryOK()
	if !ok || subtype != 4 || len(uuid) != 16 || slices.Equal(uuid, make([]byte, 16)) {
		return fail()
	}
	mechanisms, ok := fields["mechanisms"].ArrayOK()
	if !ok {
		return fail()
	}
	mechanismList, err := mechanisms.Values()
	if err != nil || len(mechanismList) != 1 || !textIs(mechanismList[0], "SCRAM-SHA-256") {
		return fail()
	}
	if !customMatches(fields["customData"]) {
		return fail()
	}
	if !emptyApplicationArray(fields["authenticationRestrictions"]) || !emptyApplicationArray(fields["inheritedAuthenticationRestrictions"]) {
		return fail()
	}
	roles, ok := fields["roles"].ArrayOK()
	if !ok {
		return fail()
	}
	roleList, err := roles.Values()
	if err != nil {
		return fail()
	}
	inherited, ok := fields["inheritedRoles"].ArrayOK()
	if !ok {
		return fail()
	}
	inheritedList, err := inherited.Values()
	if err != nil {
		return fail()
	}
	privileges, ok := fields["inheritedPrivileges"].ArrayOK()
	if !ok {
		return fail()
	}
	privilegeList, err := privileges.Values()
	if err != nil {
		return fail()
	}
	if len(roleList) == 0 {
		if len(inheritedList) != 0 || len(privilegeList) != 0 {
			return fail()
		}
		result.State = "authorizationLocked"
	} else {
		if !applicationRolesMatch(roleList, expected) || !applicationRolesMatch(inheritedList, expected) || !applicationPrivilegesMatch(privilegeList, expected) {
			return fail()
		}
		result.State = "active"
	}
	canonical, err := canonicalApplicationUserDocument(user)
	if err != nil {
		return fail()
	}
	sum := sha256.Sum256(canonical)
	result.UserID, result.DocumentSHA256 = hex.EncodeToString(uuid), hex.EncodeToString(sum[:])
	return result, nil
}

func emptyApplicationArray(value bson.RawValue) bool {
	array, ok := value.ArrayOK()
	if !ok {
		return false
	}
	values, err := array.Values()
	return err == nil && len(values) == 0
}
func applicationRolesMatch(roles []bson.RawValue, expected ApplicationUser) bool {
	if len(roles) != len(expected.Databases) {
		return false
	}
	seen := map[string]bool{}
	for _, role := range roles {
		fields, err := subdocument(role, "role db")
		database, ok := fields["db"].StringValueOK()
		if err != nil || len(fields) != 2 || !textIs(fields["role"], expected.Role) || !ok || !slices.Contains(expected.Databases, database) || seen[database] {
			return false
		}
		seen[database] = true
	}
	return true
}

// MongoDB 8.0 built-in read/readWrite grants, checked as sets. Changes to
// these expansions require explicit compatibility review, never wider access.
// https://raw.githubusercontent.com/mongodb/mongo/r8.0.0/src/mongo/db/auth/builtin_roles.yml
func applicationPrivilegesMatch(privileges []bson.RawValue, expected ApplicationUser) bool {
	actions := []string{"changeStream", "collStats", "dbHash", "dbStats", "find", "killCursors", "listCollections", "listIndexes", "listSearchIndexes", "planCacheRead"}
	if expected.Role == "readWrite" {
		actions = append(actions, "cleanupStructuredEncryptionData", "compactStructuredEncryptionData", "convertToCapped", "createCollection", "createIndex", "createSearchIndexes", "dropCollection", "dropIndex", "dropSearchIndex", "insert", "remove", "renameCollectionSameDB", "update", "updateSearchIndex")
	}
	if len(privileges) != 2*len(expected.Databases) {
		return false
	}
	seen := map[string]bool{}
	for _, privilege := range privileges {
		entry, err := subdocument(privilege, "resource actions")
		if err != nil || len(entry) != 2 {
			return false
		}
		resource, err := subdocument(entry["resource"], "db collection")
		if err != nil || len(resource) != 2 {
			return false
		}
		database, dbOK := resource["db"].StringValueOK()
		collection, collectionOK := resource["collection"].StringValueOK()
		key := database + "/" + collection
		if !dbOK || !collectionOK || !slices.Contains(expected.Databases, database) || (collection != "" && collection != "system.js") || seen[key] {
			return false
		}
		seen[key] = true
		array, ok := entry["actions"].ArrayOK()
		if !ok {
			return false
		}
		values, err := array.Values()
		if err != nil || len(values) != len(actions) {
			return false
		}
		actionSeen := map[string]bool{}
		for _, value := range values {
			action, ok := value.StringValueOK()
			if !ok || !slices.Contains(actions, action) || actionSeen[action] {
				return false
			}
			actionSeen[action] = true
		}
	}
	return true
}

// Every array in this validated, closed user response is a set (roles,
// privileges, actions, mechanisms, or empty restrictions). Canonicalize both
// document keys and set members before comparing/hashing. Do not reuse this
// normalization for responses containing ordered arrays.
func canonicalApplicationUserDocument(raw bson.Raw) ([]byte, error) {
	var value bson.D
	if bson.Unmarshal(raw, &value) != nil {
		return nil, errApplicationAccess
	}
	canonical, err := canonicalApplicationUserValue(value)
	if err != nil {
		return nil, errApplicationAccess
	}
	encoded, err := bson.Marshal(canonical)
	if err != nil {
		return nil, errApplicationAccess
	}
	return encoded, nil
}
func canonicalApplicationUserValue(value any) (any, error) {
	switch current := value.(type) {
	case bson.D:
		for index := range current {
			normalized, err := canonicalApplicationUserValue(current[index].Value)
			if err != nil {
				return nil, err
			}
			current[index].Value = normalized
		}
		slices.SortFunc(current, func(left, right bson.E) int { return bytes.Compare([]byte(left.Key), []byte(right.Key)) })
		return current, nil
	case bson.A:
		type member struct {
			value   any
			encoded []byte
		}
		members := make([]member, 0, len(current))
		for _, entry := range current {
			normalized, err := canonicalApplicationUserValue(entry)
			if err != nil {
				return nil, err
			}
			encoded, err := bson.Marshal(bson.D{{Key: "value", Value: normalized}})
			if err != nil {
				return nil, errApplicationAccess
			}
			members = append(members, member{normalized, encoded})
		}
		slices.SortFunc(members, func(left, right member) int { return bytes.Compare(left.encoded, right.encoded) })
		result := make(bson.A, len(members))
		for index, entry := range members {
			result[index] = entry.value
		}
		return result, nil
	default:
		return value, nil
	}
}
