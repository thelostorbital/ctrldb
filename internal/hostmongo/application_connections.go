// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// ApplicationConnections is a complete, bounded observation on one mongod.
// It is evidence only, not permission to lock a user or change a secret.
type ApplicationConnections struct {
	ReplicaSet string    `json:"replicaSet"`
	Node       string    `json:"node"`
	User       string    `json:"user"`
	AuthDB     string    `json:"authDB"`
	Active     int       `json:"active"`
	Idle       int       `json:"idle"`
	StartedAt  time.Time `json:"startedAt"`
	ObservedAt time.Time `json:"observedAt"`
}

// ObserveApplicationConnections uses the existing loopback TLS PBM credential.
// The server must grant inprog; authorization failures never imply zero clients.
func ObserveApplicationConnections(ctx context.Context, id Identity, ca []byte, password host.Secret, user string) (result ApplicationConnections, err error) {
	if ctx == nil || ctx.Err() != nil || !applicationUser.MatchString(user) {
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
			result, err = ApplicationConnections{}, errApplicationAccess
		}
	}()
	return observeApplicationConnections(ctx, client.Database("admin"), id, user)
}

func observeApplicationConnections(ctx context.Context, admin *mongo.Database, id Identity, user string) (result ApplicationConnections, err error) {
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || !applicationUser.MatchString(user) {
		return result, errApplicationAccess
	}
	return observeNamedUserConnections(ctx, admin, id, user)
}

// Internal callers may also inspect rootAdmin. The public application observer
// continues to reject administrator names. This is a snapshot, not a lock.
func observeNamedUserConnections(ctx context.Context, admin *mongo.Database, id Identity, user string) (result ApplicationConnections, err error) {
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !id.valid() || (!applicationUser.MatchString(user) && user != "rootAdmin") {
		return result, errApplicationAccess
	}
	result = ApplicationConnections{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS, User: user, AuthDB: "admin", StartedAt: walltime.Now()}
	// MongoDB 8.0 documents effectiveUsers as {user, db} entries. Exclude
	// separate idle-session/cursor records so they cannot inflate connections.
	// https://www.mongodb.com/docs/v8.0/reference/operator/aggregation/currentop/
	pipeline := mongo.Pipeline{
		{{Key: "$currentOp", Value: bson.D{{Key: "allUsers", Value: true}, {Key: "idleConnections", Value: true}, {Key: "idleSessions", Value: false}, {Key: "idleCursors", Value: false}}}},
		{{Key: "$project", Value: bson.D{{Key: "_id", Value: 0}, {Key: "effectiveUsers", Value: 1}, {Key: "active", Value: 1}, {Key: "connectionId", Value: 1}}}},
	}
	cursor, err := admin.Aggregate(ctx, pipeline, options.Aggregate().SetBatchSize(128))
	if err != nil {
		return ApplicationConnections{}, errApplicationAccess
	}
	defer func() {
		if cursor.Close(ctx) != nil {
			result, err = ApplicationConnections{}, errApplicationAccess
		}
	}()
	seen := map[int64]bool{}
	rows := 0
	for cursor.Next(ctx) {
		rows++
		if rows > 10000 {
			return ApplicationConnections{}, errApplicationAccess
		}
		matched, active, connection, parseErr := applicationConnection(cursor.Current, user)
		if parseErr != nil || matched && seen[connection] {
			return ApplicationConnections{}, errApplicationAccess
		}
		if matched {
			seen[connection] = true
			if active {
				result.Active++
			} else {
				result.Idle++
			}
		}
	}
	if cursor.Err() != nil || ctx.Err() != nil || cursor.ID() != 0 {
		return ApplicationConnections{}, errApplicationAccess
	}
	result.ObservedAt = walltime.Now()
	return result, nil
}

func applicationConnection(raw bson.Raw, user string) (matched, active bool, connection int64, err error) {
	fields, err := document(raw, "effectiveUsers active connectionId")
	if err != nil {
		return false, false, 0, errApplicationAccess
	}
	value, present := fields["effectiveUsers"]
	if !present {
		return false, false, 0, nil // Internal operations have no effective user.
	}
	array, ok := value.ArrayOK()
	if !ok {
		return false, false, 0, errApplicationAccess
	}
	users, err := array.Values()
	if err != nil {
		return false, false, 0, errApplicationAccess
	}
	for _, entry := range users {
		identity, parseErr := subdocument(entry, "user db")
		name, nameOK := identity["user"].StringValueOK()
		database, dbOK := identity["db"].StringValueOK()
		if parseErr != nil || !nameOK || !dbOK || name == "" || database == "" {
			return false, false, 0, errApplicationAccess
		}
		matched = matched || name == user && database == "admin"
	}
	if !matched {
		return false, false, 0, nil
	}
	active, ok = fields["active"].BooleanOK()
	connection, err = connectionNumber(fields["connectionId"])
	if !ok || err != nil {
		return false, false, 0, errApplicationAccess
	}
	return true, active, connection, nil
}

func connectionNumber(value bson.RawValue) (int64, error) {
	var number int64
	switch value.Type {
	case bson.TypeInt32:
		number = int64(value.Int32())
	case bson.TypeInt64:
		number = value.Int64()
	default:
		return 0, errApplicationAccess
	}
	if number <= 0 {
		return 0, errApplicationAccess
	}
	return number, nil
}
