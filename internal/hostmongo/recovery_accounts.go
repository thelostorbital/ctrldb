// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errRecoveredAccounts = errors.New("recovered database accounts not taken over; preserve records and investigate")

// recoveredAccountLimit bounds the users, and separately the roles, that one
// recovery removes. CtrlDB itself creates at most two users per profile.
const recoveredAccountLimit = 500

// RecoveredAccounts is the public result of taking over a restored database's
// accounts. It carries counts, never names: a lost environment may have held
// accounts that CtrlDB did not create.
type RecoveredAccounts struct {
	RemovedUsers int       `json:"removedUsers"`
	RemovedRoles int       `json:"removedRoles"`
	RootVerified bool      `json:"rootVerified"`
	ObservedAt   time.Time `json:"observedAt"`
}

// RecoveredAccountsAuthority is the operation's custody check, repeated before
// every account change.
type RecoveredAccountsAuthority interface {
	RevalidateRecoveredAccounts(context.Context) error
}

type recoveredPrincipal struct{ name, database string }

// TakeOverRecoveredAccounts makes a restored database's accounts this
// deployment's own. PBM's logical restore replaces every user and role except
// the user it runs as, so afterwards rootAdmin has the lost environment's
// password and its application users can still sign in (rehearsed with the
// pinned images, 1 January 2027). As pbmUser, whose role holds every action,
// this gives rootAdmin this deployment's password and operation, removes every
// other restored user and role, and proves the result by reading it back and
// by signing in as rootAdmin. It never retries a change.
func TakeOverRecoveredAccounts(ctx context.Context, id Identity, ca []byte, pbmPassword, rootPassword host.Secret, operation string, authority RecoveredAccountsAuthority) (result RecoveredAccounts, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || operation == "" || len(operation) > 128 {
		return result, errRecoveredAccounts
	}
	opts, err := clientOptions(id, ca, pbmPassword, walltime.Now())
	if err != nil {
		return result, errRecoveredAccounts
	}
	root, err := credentialOptions(id, ca, "rootAdmin", rootPassword, loopbackAddress, "ctrldb-recovery", walltime.Now())
	if err != nil {
		return result, errRecoveredAccounts
	}
	value := rootPassword.CopyBytes()
	defer clear(value)
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errRecoveredAccounts
	}
	command := func(ctx context.Context, database string, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database(database), c)
	}
	result, err = takeOverRecoveredAccounts(ctx, id, string(value), operation, authority, command)
	if closeClient() != nil || err != nil {
		return result, errRecoveredAccounts
	}
	if err := proveRecoveredRoot(ctx, id, func() (*mongo.Client, func() error, error) { return connect(ctx, root) }); err != nil {
		return result, errRecoveredAccounts
	}
	result.RootVerified, result.ObservedAt = true, walltime.Now()
	return result, nil
}

func proveRecoveredRoot(ctx context.Context, id Identity, open func() (*mongo.Client, func() error, error)) error {
	client, closeClient, err := open()
	if err != nil {
		return errRecoveredAccounts
	}
	// hello needs no sign-in; listing users does, and proves the root role.
	hello, err := pbmCommand(ctx, client.Database("admin"), bson.D{{Key: "hello", Value: 1}})
	if err == nil {
		err = verifyHello(hello, id)
	}
	if err == nil {
		_, err = pbmCommand(ctx, client.Database("admin"), applicationUserInfoCommand("rootAdmin"))
	}
	if closeClient() != nil || err != nil {
		return errRecoveredAccounts
	}
	return nil
}

func takeOverRecoveredAccounts(ctx context.Context, id Identity, rootPassword, operation string, authority RecoveredAccountsAuthority, command func(context.Context, string, bson.D) (bson.Raw, error)) (RecoveredAccounts, error) {
	var result RecoveredAccounts
	fail := func() (RecoveredAccounts, error) { return result, errRecoveredAccounts }
	hello, err := command(ctx, "admin", bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return fail()
	}
	users, roles, err := recoveredPrincipals(ctx, command)
	if err != nil {
		return fail()
	}
	root, pbm, role := recoveredPrincipal{"rootAdmin", "admin"}, recoveredPrincipal{"pbmUser", "admin"}, recoveredPrincipal{"pbmAnyAction", "admin"}
	// A CtrlDB database always holds these three. Anything else is not the
	// database this recovery reviewed, so nothing is changed.
	if !slices.Contains(users, root) || !slices.Contains(users, pbm) || !slices.Contains(roles, role) {
		return fail()
	}
	change := func(database string, c bson.D) bool {
		if ctx.Err() != nil || authority.RevalidateRecoveredAccounts(ctx) != nil {
			return false
		}
		c = append(c, bson.E{Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}})
		raw, err := command(ctx, database, c)
		if err != nil {
			return false
		}
		fields, err := document(raw, "ok $clusterTime operationTime")
		return err == nil && number(fields["ok"], 1)
	}
	local := bson.A{bson.D{{Key: "clientSource", Value: bson.A{"127.0.0.1/32"}}}}
	if !change("admin", bson.D{{Key: "updateUser", Value: root.name}, {Key: "pwd", Value: rootPassword}, {Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}}}, {Key: "authenticationRestrictions", Value: local},
		{Key: "customData", Value: bson.D{{Key: "ctrldbOperation", Value: operation}}}}) {
		return fail()
	}
	for _, u := range users {
		if u == root || u == pbm {
			continue
		}
		if !change(u.database, bson.D{{Key: "dropUser", Value: u.name}}) {
			return fail()
		}
		result.RemovedUsers++
	}
	for _, r := range roles {
		if r == role {
			continue
		}
		if !change(r.database, bson.D{{Key: "dropRole", Value: r.name}}) {
			return fail()
		}
		result.RemovedRoles++
	}
	users, roles, err = recoveredPrincipals(ctx, command)
	if err != nil || len(users) != 2 || !slices.Contains(users, root) || !slices.Contains(users, pbm) || !slices.Equal(roles, []recoveredPrincipal{role}) {
		return fail()
	}
	for _, name := range []string{root.name, pbm.name} {
		raw, err := command(ctx, "admin", applicationUserInfoCommand(name))
		if err != nil {
			return fail()
		}
		uuid, err := recoveredUserID(raw)
		if err != nil {
			return fail()
		}
		if _, err := administrativeUserDigest(raw, name, operation, uuid); err != nil {
			return fail()
		}
	}
	if authority.RevalidateRecoveredAccounts(ctx) != nil || ctx.Err() != nil {
		return fail()
	}
	return result, nil
}

// recoveredPrincipals lists every user and every custom role of every
// database. It projects names only; credentials are never read.
func recoveredPrincipals(ctx context.Context, command func(context.Context, string, bson.D) (bson.Raw, error)) (users, roles []recoveredPrincipal, err error) {
	read := func(collection, name string) ([]recoveredPrincipal, error) {
		raw, err := command(ctx, "admin", bson.D{{Key: "find", Value: collection}, {Key: "filter", Value: bson.D{}}, {Key: "projection", Value: bson.D{{Key: "_id", Value: 1}, {Key: name, Value: 1}, {Key: "db", Value: 1}}},
			{Key: "sort", Value: bson.D{{Key: "_id", Value: 1}}}, {Key: "limit", Value: int64(recoveredAccountLimit + 1)}, {Key: "batchSize", Value: int32(recoveredAccountLimit + 1)}, {Key: "singleBatch", Value: true},
			{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}})
		if err != nil {
			return nil, errRecoveredAccounts
		}
		fields, err := documentLimits(raw, "cursor ok $clusterTime operationTime", 256<<10, 1024)
		if err != nil || !number(fields["ok"], 1) {
			return nil, errRecoveredAccounts
		}
		cursor, ok := fields["cursor"].DocumentOK()
		if !ok {
			return nil, errRecoveredAccounts
		}
		fields, err = documentLimits(cursor, "firstBatch id ns", 256<<10, 1024)
		if err != nil || !number(fields["id"], 0) || !textIs(fields["ns"], "admin."+collection) {
			return nil, errRecoveredAccounts
		}
		batch, ok := fields["firstBatch"].ArrayOK()
		if !ok {
			return nil, errRecoveredAccounts
		}
		values, err := batch.Values()
		if err != nil || len(values) > recoveredAccountLimit {
			return nil, errRecoveredAccounts
		}
		out := make([]recoveredPrincipal, 0, len(values))
		for _, v := range values {
			row, err := subdocument(v, "_id "+name+" db")
			principal, nameOK := row[name].StringValueOK()
			database, databaseOK := row["db"].StringValueOK()
			if err != nil || !nameOK || !databaseOK || principal == "" || database == "" || (database != "$external" && strings.ContainsAny(database, "/\\. \"$\x00")) || !textIs(row["_id"], database+"."+principal) {
				return nil, errRecoveredAccounts
			}
			out = append(out, recoveredPrincipal{principal, database})
		}
		return out, nil
	}
	if users, err = read("system.users", "user"); err != nil {
		return nil, nil, err
	}
	roles, err = read("system.roles", "role")
	return users, roles, err
}

func recoveredUserID(raw bson.Raw) (string, error) {
	fields, err := documentLimits(raw, "users ok $clusterTime operationTime", 256<<10, 1024)
	if err != nil {
		return "", errRecoveredAccounts
	}
	array, ok := fields["users"].ArrayOK()
	if !ok {
		return "", errRecoveredAccounts
	}
	values, err := array.Values()
	if err != nil || len(values) != 1 {
		return "", errRecoveredAccounts
	}
	user, ok := values[0].DocumentOK()
	if !ok {
		return "", errRecoveredAccounts
	}
	id := administrativeUUID(user.Lookup("userId"))
	if id == "" {
		return "", errRecoveredAccounts
	}
	return id, nil
}
