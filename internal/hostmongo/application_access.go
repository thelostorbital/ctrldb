// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/auth"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errApplicationAccess = errors.New("application access incomplete; preserve records and investigate")

// applicationAccessFailure carries a fixed step name for diagnostics. It is
// still errApplicationAccess and never carries server or credential text.
type applicationAccessFailure struct{ stage string }

func (f applicationAccessFailure) Error() string        { return errApplicationAccess.Error() }
func (f applicationAccessFailure) Is(target error) bool { return target == errApplicationAccess }

// ApplicationAccessStage names the fixed step at which application user
// creation stopped, or "unrecorded" for any other error.
func ApplicationAccessStage(err error) string {
	var f applicationAccessFailure
	if errors.As(err, &f) {
		return f.stage
	}
	return "unrecorded"
}

var (
	applicationUser     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}[a-z0-9]-[ab]$`)
	applicationDatabase = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
)

// ApplicationUser is one scoped SCRAM-SHA-256 user. It never carries a
// password; callers pass that separately as a host.Secret.
type ApplicationUser struct {
	Name        string
	Role        string
	Databases   []string
	OperationID string
}

func (u ApplicationUser) valid() bool {
	if !applicationUser.MatchString(u.Name) || (u.Role != "read" && u.Role != "readWrite") || len(u.Databases) == 0 || len(u.Databases) > 16 || u.OperationID == "" || len(u.OperationID) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, d := range u.Databases {
		if seen[d] || !applicationDatabase.MatchString(d) || d == "admin" || d == "config" || d == "local" {
			return false
		}
		seen[d] = true
	}
	return true
}

// ApplicationAccessProof records what the new credential could and could not
// do through the private TLS endpoint. It contains no credential material.
type ApplicationAccessProof struct {
	User                 string    `json:"user"`
	Address              string    `json:"address"`
	Database             string    `json:"database"`
	Authenticated        bool      `json:"authenticated"`
	WriteReadVerified    bool      `json:"writeReadVerified"`
	WrongPasswordRefused bool      `json:"wrongPasswordRefused"`
	AdminReadRefused     bool      `json:"adminReadRefused"`
	ObservedAt           time.Time `json:"observedAt"`
}

// contextStage marks a step whose context had ended, without claiming that
// the context caused the failure.
func contextStage(ctx context.Context, stage string) string {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return stage + "-deadline"
	case context.Canceled:
		return stage + "-canceled"
	}
	return stage
}

func connect(ctx context.Context, opts *options.ClientOptions) (*mongo.Client, func() error, error) {
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, nil, errApplicationAccess
	}
	return client, func() error {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		return client.Disconnect(closeCtx)
	}, nil
}

// CreateApplicationUser creates one absent user as rootAdmin over the
// loopback endpoint with majority write concern. An existing user of the
// same name is never modified or adopted. The verified original UUID and
// authorization observation are returned for durable provisioning custody.
func CreateApplicationUser(ctx context.Context, id Identity, ca []byte, rootPassword host.Secret, user ApplicationUser, password host.Secret) (ApplicationUserState, error) {
	return createApplicationUserOnHost(ctx, id, ca, rootPassword, user, password, false)
}

// CreateApplicationStandbyUser creates only an absent b slot with no roles.
// Its credential must remain undistributed. Authorization locking does not
// claim authentication revocation; rotation must replace this password.
func CreateApplicationStandbyUser(ctx context.Context, id Identity, ca []byte, rootPassword host.Secret, user ApplicationUser, password host.Secret) (ApplicationUserState, error) {
	if !strings.HasSuffix(user.Name, "-b") {
		return ApplicationUserState{}, errApplicationAccess
	}
	return createApplicationUserOnHost(ctx, id, ca, rootPassword, user, password, true)
}

func createApplicationUserOnHost(ctx context.Context, id Identity, ca []byte, rootPassword host.Secret, user ApplicationUser, password host.Secret, locked bool) (result ApplicationUserState, err error) {
	if ctx == nil || ctx.Err() != nil || !user.valid() {
		return ApplicationUserState{}, errApplicationAccess
	}
	opts, err := credentialOptions(id, ca, "rootAdmin", rootPassword, loopbackAddress, "ctrldb-access", walltime.Now())
	if err != nil {
		return ApplicationUserState{}, applicationAccessFailure{"options"}
	}
	value := password.CopyBytes()
	defer clear(value)
	if len(value) != 43 {
		return ApplicationUserState{}, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return ApplicationUserState{}, applicationAccessFailure{"connect"}
	}
	defer func() {
		if closeClient() != nil && err == nil {
			result, err = ApplicationUserState{}, applicationAccessFailure{"disconnect"}
		}
	}()
	return createApplicationUser(ctx, client.Database("admin"), user, password, locked)
}

func createApplicationUser(ctx context.Context, admin *mongo.Database, user ApplicationUser, password host.Secret, locked bool) (ApplicationUserState, error) {
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !user.valid() {
		return ApplicationUserState{}, errApplicationAccess
	}
	value := password.CopyBytes()
	defer clear(value)
	if _, err := host.DatabasePasswordFromBytes(value); err != nil {
		return ApplicationUserState{}, errApplicationAccess
	}
	before, err := observeApplicationUser(ctx, admin, user)
	if err != nil {
		return ApplicationUserState{}, applicationAccessFailure{contextStage(ctx, "observe-before")}
	}
	if before.State != "absent" {
		return ApplicationUserState{}, applicationAccessFailure{"present-before"}
	}
	roles := bson.A{}
	databases := slices.Clone(user.Databases)
	slices.Sort(databases)
	for _, database := range databases {
		if locked {
			continue
		}
		roles = append(roles, bson.D{{Key: "role", Value: user.Role}, {Key: "db", Value: database}})
	}
	// MongoDB permits an empty roles array for an authorization-locked user.
	// https://www.mongodb.com/docs/v8.0/reference/command/createuser/
	command := bson.D{{Key: "createUser", Value: user.Name}, {Key: "pwd", Value: string(value)},
		{Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}}, {Key: "roles", Value: roles},
		{Key: "customData", Value: bson.D{{Key: "ctrldbOperation", Value: user.OperationID}}},
		// An explicit document: the driver's WriteConcern struct has no BSON
		// tags and encodes as {w, journal: null}, which the server refuses as
		// an unknown field (live attempts 115 and 116).
		{Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
	raw, err := pbmCommand(ctx, admin, command)
	if err != nil || ctx.Err() != nil {
		return ApplicationUserState{}, applicationAccessFailure{contextStage(ctx, "command")}
	}
	fields, err := document(raw, "ok $clusterTime operationTime")
	if err != nil || !number(fields["ok"], 1) {
		return ApplicationUserState{}, applicationAccessFailure{"reply"}
	}
	after, err := observeApplicationUser(ctx, admin, user)
	wantState := "active"
	if locked {
		wantState = "authorizationLocked"
	}
	if err != nil {
		return ApplicationUserState{}, applicationAccessFailure{contextStage(ctx, "observe-after")}
	}
	if after.State != wantState {
		return ApplicationUserState{}, applicationAccessFailure{"state-after"}
	}
	return after, nil
}

// ProveApplicationAccess connects as the new user to the member's private
// address, verifying the server certificate for that IP. A readWrite user
// writes, reads back and removes one probe document in a dedicated
// collection; a read user lists it. It then requires a wrong password and a
// read of admin.system.users to be refused.
func ProveApplicationAccess(ctx context.Context, id Identity, ca []byte, address string, user ApplicationUser, password host.Secret) (ApplicationAccessProof, error) {
	proof := ApplicationAccessProof{User: user.Name, Address: address}
	if ctx == nil || ctx.Err() != nil || !user.valid() || address == loopbackAddress {
		return proof, errApplicationAccess
	}
	database := slices.Min(user.Databases)
	proof.Database = database
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	opts, err := credentialOptions(id, ca, user.Name, password, address, "ctrldb-access-proof", walltime.Now())
	if err != nil {
		return proof, errApplicationAccess
	}
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return proof, err
	}
	probe := client.Database(database).Collection("ctrldb_access_probe")
	if user.Role == "readWrite" {
		majority := options.Collection().SetWriteConcern(writeconcern.Majority())
		probe = client.Database(database).Collection("ctrldb_access_probe", majority)
		if proveApplicationWrite(ctx, probe) != nil {
			_ = closeClient()
			return proof, errApplicationAccess
		}
		proof.WriteReadVerified = true
	} else {
		cursor, err := probe.Find(ctx, bson.D{}, options.Find().SetLimit(1))
		if err != nil || cursor.Close(ctx) != nil {
			_ = closeClient()
			return proof, errApplicationAccess
		}
	}
	proof.Authenticated = true
	err = client.Database("admin").Collection("system.users").FindOne(ctx, bson.D{}).Err()
	var command mongo.ServerError
	proof.AdminReadRefused = errors.As(err, &command) && command.HasErrorCode(13)
	if closeClient() != nil || !proof.AdminReadRefused {
		return proof, errApplicationAccess
	}
	wrong, err := host.NewDatabasePassword()
	if err != nil {
		return proof, errApplicationAccess
	}
	opts, err = credentialOptions(id, ca, user.Name, wrong, address, "ctrldb-access-proof", walltime.Now())
	if err != nil {
		return proof, errApplicationAccess
	}
	client, closeClient, err = connect(ctx, opts)
	if err != nil {
		return proof, err
	}
	pingErr := client.Ping(ctx, nil)
	if closeClient() != nil {
		return proof, errApplicationAccess
	}
	// Only an authentication failure counts: a timeout or network error would
	// prove nothing about the credential boundary.
	proof.WrongPasswordRefused = pingErr != nil && isAuthenticationFailure(pingErr)
	proof.ObservedAt = walltime.Now()
	if !proof.WrongPasswordRefused {
		return proof, errApplicationAccess
	}
	return proof, nil
}

// proveApplicationWrite removes only its random marker. The collection may
// already contain application data or markers from concurrent probes.
func proveApplicationWrite(ctx context.Context, probe *mongo.Collection) error {
	marker := make([]byte, 16)
	if _, err := rand.Read(marker); err != nil {
		return errApplicationAccess
	}
	key := hex.EncodeToString(marker)
	if _, err := probe.InsertOne(ctx, bson.D{{Key: "_id", Value: key}}); err != nil {
		return errApplicationAccess
	}
	var got struct {
		ID string `bson:"_id"`
	}
	filter := bson.D{{Key: "_id", Value: key}}
	found := probe.FindOne(ctx, filter).Decode(&got)
	deleted, deleteErr := probe.DeleteOne(ctx, filter)
	if found != nil || got.ID != key || deleteErr != nil || deleted.DeletedCount != 1 {
		return errApplicationAccess
	}
	return nil
}

// isAuthenticationFailure accepts only the server's AuthenticationFailed
// (18) inside the driver's authentication error.
func isAuthenticationFailure(err error) bool {
	var command mongo.ServerError
	if errors.As(err, &command) && command.HasErrorCode(18) {
		return true
	}
	var authErr *auth.Error
	var server driver.Error
	return errors.As(err, &authErr) && errors.As(authErr.Inner(), &server) && server.Code == 18
}
