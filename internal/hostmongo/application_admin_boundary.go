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

// ApplicationAdministrativeBoundary is a complete, twice-read user inventory
// with the expected local-only administrators and no rootAdmin connections.
// It is NOT an exclusive lock: callers must retain operation/host exclusion
// and trusted runtime custody. A human with host root can bypass those locks.
type ApplicationAdministrativeBoundary struct {
	Schema          string    `json:"schema"`
	OperationID     string    `json:"operationId"`
	ReplicaSet      string    `json:"replicaSet"`
	Node            string    `json:"node"`
	InventorySHA256 string    `json:"inventorySHA256"`
	ObservedAt      time.Time `json:"observedAt"`
	ValidUntil      time.Time `json:"validUntil"`
}

// ObserveApplicationAdministrativeBoundary reads every database's user list,
// exact application privileges and both installed administrators. No password
// hashes are requested or retained, and no users or roles are changed.
func ObserveApplicationAdministrativeBoundary(ctx context.Context, id Identity, ca []byte, password host.Secret, operation string, users []ApplicationUser) (result ApplicationAdministrativeBoundary, err error) {
	if ctx == nil || ctx.Err() != nil || !validAdministrativeUsers(operation, users) {
		return result, errApplicationAccess
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errApplicationAccess
	}
	defer func() {
		if closeClient() != nil {
			result, err = ApplicationAdministrativeBoundary{}, errApplicationAccess
		}
	}()
	return observeApplicationAdministrativeBoundary(ctx, client.Database("admin"), id, operation, users)
}

func validAdministrativeUsers(operation string, users []ApplicationUser) bool {
	if !validApplicationRotationOperation(operation) || len(users) < 2 || len(users) > 16 || len(users)%2 != 0 {
		return false
	}
	names := map[string]bool{}
	for _, u := range users {
		if !u.valid() || u.OperationID != operation || names[u.Name] {
			return false
		}
		names[u.Name] = true
	}
	for _, u := range users {
		base := u.Name[:len(u.Name)-1]
		if !names[base+"a"] || !names[base+"b"] {
			return false
		}
	}
	return true
}

func observeApplicationAdministrativeBoundary(ctx context.Context, admin *mongo.Database, id Identity, operation string, users []ApplicationUser) (ApplicationAdministrativeBoundary, error) {
	return observeApplicationBoundaryWithRetirements(ctx, admin, id, operation, users, nil)
}

func observeApplicationBoundaryWithRetirements(ctx context.Context, admin *mongo.Database, id Identity, operation string, users []ApplicationUser, retirements []ApplicationRetirementUser) (ApplicationAdministrativeBoundary, error) {
	fail := func() (ApplicationAdministrativeBoundary, error) {
		return ApplicationAdministrativeBoundary{}, errApplicationAccess
	}
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || !validAdministrativeUsers(operation, users) || !validRetirementInventory(users, retirements) {
		return fail()
	}
	users = slices.Clone(users)
	for i := range users {
		users[i].Databases = slices.Clone(users[i].Databases)
	}
	retirements = slices.Clone(retirements)
	for i := range retirements {
		retirements[i].User.Databases = slices.Clone(retirements[i].User.Databases)
	}
	slices.SortFunc(users, func(a, b ApplicationUser) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	started := walltime.Now()
	until := started.Add(30 * time.Second)
	bounded, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	previous := ""
	for range 2 {
		digest, err := readAdministrativeInventory(bounded, admin, id, operation, users, retirements)
		if err != nil || previous != "" && digest != previous {
			return fail()
		}
		previous = digest
	}
	now := walltime.Now()
	if bounded.Err() != nil || now.Before(started) || !now.Before(until) {
		return fail()
	}
	return ApplicationAdministrativeBoundary{"HostApplicationAdministrativeBoundaryV1", operation, id.ReplicaSet, id.MemberDNS, previous, started, until}, nil
}

func readAdministrativeInventory(ctx context.Context, admin *mongo.Database, id Identity, operation string, users []ApplicationUser, retirements []ApplicationRetirementUser) (string, error) {
	fail := func() (string, error) { return "", errApplicationAccess }
	// All-user queries cannot request privileges or authentication restrictions.
	// Read those separately for each enumerated identity, then repeat the pass.
	// https://www.mongodb.com/docs/v8.0/reference/command/usersinfo/
	raw, err := pbmCommand(ctx, admin, bson.D{{Key: "usersInfo", Value: bson.D{{Key: "forAllDBs", Value: true}}}, {Key: "showCredentials", Value: false}, {Key: "showCustomData", Value: true}})
	if err != nil {
		return fail()
	}
	identities, err := administrativeInventoryIdentities(raw, users)
	if err != nil {
		return fail()
	}
	digests := make([]string, 0, len(users)+3)
	for _, name := range []string{"rootAdmin", "pbmUser"} {
		raw, err = pbmCommand(ctx, admin, applicationUserInfoCommand(name))
		if err != nil {
			return fail()
		}
		digest, parseErr := administrativeUserDigest(raw, name, operation, identities[name])
		if parseErr != nil {
			return fail()
		}
		digests = append(digests, digest)
	}
	for _, u := range users {
		state, err := observeInventoryApplicationUser(ctx, admin, u, retirements)
		if err != nil || state.State == "absent" || state.UserID != identities[u.Name] {
			return fail()
		}
		digests = append(digests, state.DocumentSHA256)
	}
	raw, err = pbmCommand(ctx, admin, bson.D{{Key: "rolesInfo", Value: bson.D{{Key: "role", Value: "pbmAnyAction"}, {Key: "db", Value: "admin"}}}, {Key: "showPrivileges", Value: true}, {Key: "showAuthenticationRestrictions", Value: true}})
	if err != nil {
		return fail()
	}
	role, err := administrativePBMRoleDigest(raw)
	if err != nil {
		return fail()
	}
	digests = append(digests, role)
	connections, err := observeNamedUserConnections(ctx, admin, id, "rootAdmin")
	if err != nil || connections.Active != 0 || connections.Idle != 0 || ctx.Err() != nil {
		return fail()
	}
	encoded, err := json.Marshal(digests)
	if err != nil {
		return fail()
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func administrativeInventoryIdentities(raw bson.Raw, expected []ApplicationUser) (map[string]string, error) {
	fail := func() (map[string]string, error) { return nil, errApplicationAccess }
	fields, err := documentLimits(raw, "users ok $clusterTime operationTime", 256<<10, 1024)
	if err != nil || !number(fields["ok"], 1) {
		return fail()
	}
	array, ok := fields["users"].ArrayOK()
	if !ok {
		return fail()
	}
	values, err := array.Values()
	if err != nil || len(values) != len(expected)+2 {
		return fail()
	}
	want := map[string]bool{"rootAdmin": true, "pbmUser": true}
	for _, u := range expected {
		want[u.Name] = true
	}
	result, ids := map[string]string{}, map[string]bool{}
	for _, v := range values {
		fields, err := subdocument(v, "_id userId user db mechanisms customData roles")
		name, ok := fields["user"].StringValueOK()
		uuid := administrativeUUID(fields["userId"])
		if err != nil || !ok || !want[name] || result[name] != "" || uuid == "" || ids[uuid] || !textIs(fields["db"], "admin") || !textIs(fields["_id"], "admin."+name) {
			return fail()
		}
		result[name], ids[uuid] = uuid, true
	}
	return result, nil
}

func administrativeUUID(value bson.RawValue) string {
	typeID, uuid, ok := value.BinaryOK()
	if !ok || typeID != 4 || len(uuid) != 16 || slices.Equal(uuid, make([]byte, 16)) {
		return ""
	}
	return hex.EncodeToString(uuid)
}

func administrativeUserDigest(raw bson.Raw, name, operation, uuid string) (string, error) {
	fail := func() (string, error) { return "", errApplicationAccess }
	if (name != "rootAdmin" && name != "pbmUser") || uuid == "" {
		return fail()
	}
	fields, err := documentLimits(raw, "users ok $clusterTime operationTime", 256<<10, 1024)
	if err != nil || !number(fields["ok"], 1) {
		return fail()
	}
	a, ok := fields["users"].ArrayOK()
	if !ok {
		return fail()
	}
	values, err := a.Values()
	if err != nil || len(values) != 1 {
		return fail()
	}
	user, ok := values[0].DocumentOK()
	if !ok {
		return fail()
	}
	fields, err = documentLimits(user, "_id userId user db mechanisms customData roles inheritedRoles inheritedPrivileges inheritedAuthenticationRestrictions authenticationRestrictions", 256<<10, 1024)
	if err != nil || administrativeUUID(fields["userId"]) != uuid || !textIs(fields["_id"], "admin."+name) || !textIs(fields["user"], name) || !textIs(fields["db"], "admin") {
		return fail()
	}
	mechanisms, ok := fields["mechanisms"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := mechanisms.Values()
	if err != nil || len(items) != 1 || !textIs(items[0], "SCRAM-SHA-256") {
		return fail()
	}
	custom, err := subdocument(fields["customData"], "ctrldbOperation")
	if err != nil || len(custom) != 1 || !textIs(custom["ctrldbOperation"], operation) {
		return fail()
	}
	roles := []string{"root"}
	if name == "pbmUser" {
		roles = []string{"readWrite", "backup", "clusterMonitor", "restore", "pbmAnyAction"}
	}
	if !administrativeRoles(fields["roles"], roles) || !emptyApplicationArray(fields["inheritedAuthenticationRestrictions"]) || !administrativeLocalOnly(fields["authenticationRestrictions"]) {
		return fail()
	}
	// These users already hold all actions. Their exact direct roles and local
	// restrictions are enforced; inherited expansions are included in the digest
	// so any change between passes is refused.
	for _, name := range []string{"inheritedRoles", "inheritedPrivileges"} {
		if _, ok := fields[name].ArrayOK(); !ok {
			return fail()
		}
	}
	return administrativeDocumentDigest(user)
}

func administrativeRoles(value bson.RawValue, names []string) bool {
	array, ok := value.ArrayOK()
	if !ok {
		return false
	}
	roles, err := array.Values()
	if err != nil || len(roles) != len(names) {
		return false
	}
	seen := map[string]bool{}
	for _, role := range roles {
		f, e := subdocument(role, "role db")
		n, ok := f["role"].StringValueOK()
		if e != nil || len(f) != 2 || !ok || !slices.Contains(names, n) || seen[n] || !textIs(f["db"], "admin") {
			return false
		}
		seen[n] = true
	}
	return true
}

func administrativeLocalOnly(value bson.RawValue) bool {
	a, ok := value.ArrayOK()
	if !ok {
		return false
	}
	v, e := a.Values()
	if e != nil || len(v) != 1 {
		return false
	}
	f, e := subdocument(v[0], "clientSource")
	if e != nil || len(f) != 1 {
		return false
	}
	a, ok = f["clientSource"].ArrayOK()
	if !ok {
		return false
	}
	v, e = a.Values()
	return e == nil && len(v) == 1 && textIs(v[0], "127.0.0.1/32")
}

func administrativePBMRoleDigest(raw bson.Raw) (string, error) {
	fail := func() (string, error) { return "", errApplicationAccess }
	f, e := documentLimits(raw, "roles ok $clusterTime operationTime", 256<<10, 1024)
	if e != nil || !number(f["ok"], 1) {
		return fail()
	}
	a, ok := f["roles"].ArrayOK()
	if !ok {
		return fail()
	}
	v, e := a.Values()
	if e != nil || len(v) != 1 {
		return fail()
	}
	rawRole, ok := v[0].DocumentOK()
	if !ok {
		return fail()
	}
	f, e = documentLimits(rawRole, "_id role db isBuiltin roles inheritedRoles privileges inheritedPrivileges authenticationRestrictions inheritedAuthenticationRestrictions", 256<<10, 1024)
	if id, present := f["_id"]; present && !textIs(id, "admin.pbmAnyAction") {
		return fail()
	}
	builtin, ok := f["isBuiltin"].BooleanOK()
	if e != nil || !ok || builtin || !textIs(f["role"], "pbmAnyAction") || !textIs(f["db"], "admin") {
		return fail()
	}
	for _, name := range []string{"roles", "inheritedRoles", "authenticationRestrictions", "inheritedAuthenticationRestrictions"} {
		if !emptyApplicationArray(f[name]) {
			return fail()
		}
	}
	for _, name := range []string{"privileges", "inheritedPrivileges"} {
		a, ok := f[name].ArrayOK()
		if !ok {
			return fail()
		}
		v, e := a.Values()
		if e != nil || len(v) != 1 {
			return fail()
		}
		p, e := subdocument(v[0], "resource actions")
		if e != nil || len(p) != 2 {
			return fail()
		}
		r, e := subdocument(p["resource"], "anyResource")
		any, ok := r["anyResource"].BooleanOK()
		if e != nil || len(r) != 1 || !ok || !any {
			return fail()
		}
		a, ok = p["actions"].ArrayOK()
		if !ok {
			return fail()
		}
		v, e = a.Values()
		if e != nil || len(v) != 1 || !textIs(v[0], "anyAction") {
			return fail()
		}
	}
	return administrativeDocumentDigest(rawRole)
}

func administrativeDocumentDigest(raw bson.Raw) (string, error) {
	canonical, err := canonicalApplicationUserDocument(raw)
	if err != nil {
		return "", errApplicationAccess
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
