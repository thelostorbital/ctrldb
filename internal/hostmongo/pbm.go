// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostmongo provides fixed private database observations and guarded
// single-attempt PBM configuration creation.
// It exposes neither a driver client nor arbitrary commands or connection URIs.
package hostmongo

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var errObservation = errors.New("PBM heartbeat unavailable, stale or inconsistent")

// ErrPending means the registry is still empty. It permits another bounded
// observation while the original process and claim remain verified.
var ErrPending = errors.New("PBM heartbeat has not appeared")

type Identity struct{ ReplicaSet, MemberDNS string }

// Timestamp preserves both parts of MongoDB's logical clock.
type Timestamp struct {
	Seconds   uint32 `json:"seconds"`
	Increment uint32 `json:"increment"`
}

func (t Timestamp) after(other Timestamp) bool {
	return t.Seconds > other.Seconds || t.Seconds == other.Seconds && t.Increment > other.Increment
}

// Snapshot describes a heartbeat, not protection, usable backups or restoration.
// In particular StorageHealthy is only PBM's reported connectivity check.
type Snapshot struct {
	ReplicaSet     string    `json:"replicaSet"`
	Node           string    `json:"node"`
	RegistryID     string    `json:"registryId"`
	PBMVersion     string    `json:"pbmVersion"`
	MongoVersion   string    `json:"mongoVersion"`
	Heartbeat      Timestamp `json:"heartbeat"`
	ClusterTime    Timestamp `json:"clusterTime"`
	StorageHealthy bool      `json:"storageHealthy"`
	ObservedAt     time.Time `json:"observedAt"`
}

var replicaName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

func (id Identity) valid() bool {
	if !replicaName.MatchString(id.ReplicaSet) || len(id.MemberDNS) > 253 || !strings.Contains(id.MemberDNS, ".") || net.ParseIP(id.MemberDNS) != nil {
		return false
	}
	for _, label := range strings.Split(id.MemberDNS, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// ObservePBM uses the initialized PBM account only for hello and a bounded find.
// It does not call PBM's ListAgentStatuses, which deletes stale registry entries.
// The owner must surround this observation with claim/input/process checks.
func ObservePBM(ctx context.Context, id Identity, ca []byte, password host.Secret) (snapshot Snapshot, err error) {
	if ctx == nil || ctx.Err() != nil {
		return Snapshot{}, errObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return Snapshot{}, errObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return Snapshot{}, errObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = Snapshot{}, errObservation
		}
	}()
	admin := client.Database("admin")
	first, err := pbmCommand(ctx, admin, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(first, id) != nil {
		return Snapshot{}, errObservation
	}
	if _, err := clusterClock(first, walltime.Now()); err != nil {
		return Snapshot{}, errObservation
	}
	// No projection: unknown/duplicate registry fields must also be rejected.
	// Limit two detects unexpected extra agents; singleBatch prevents getMore.
	result, err := pbmCommand(ctx, admin, pbmFindCommand())
	if err != nil {
		return Snapshot{}, errObservation
	}
	last, err := pbmCommand(ctx, admin, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(last, id) != nil || ctx.Err() != nil {
		return Snapshot{}, errObservation
	}
	return parseSnapshot(result, last, id, walltime.Now())
}

// A caller deadline takes precedence over Client.Timeout. Keep each command
// within five seconds even when the overall observation has more time left.
func pbmCommand(ctx context.Context, database *mongo.Database, command bson.D) (bson.Raw, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return database.RunCommand(ctx, command).Raw()
}

// The driver supplies maxTimeMS from the command deadline. Adding it here
// duplicates that field: RunCommand forbids it with Client.Timeout configured.
func pbmFindCommand() bson.D {
	return bson.D{
		{Key: "find", Value: "pbmAgents"}, {Key: "filter", Value: bson.D{}},
		{Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)},
		{Key: "singleBatch", Value: true},
	}
}

func clientOptions(id Identity, ca []byte, password host.Secret, now time.Time) (*options.ClientOptions, error) {
	return credentialOptions(id, ca, "pbmUser", password, loopbackAddress, "ctrldb-pbm-observer", now)
}

const loopbackAddress = "127.0.0.1"

// credentialOptions is the only client configuration: one fixed TLS endpoint
// verified against the private CA by its IP SAN, direct, no retries, no pool
// growth and no driver diagnostics. The dialer cannot reach another address.
func credentialOptions(id Identity, ca []byte, username string, password host.Secret, address, appName string, now time.Time) (*options.ClientOptions, error) {
	ip := net.ParseIP(address)
	if !id.valid() || len(ca) == 0 || len(ca) > 16<<10 || ip == nil || ip.To4() == nil || ip.String() != address || (address != loopbackAddress && !ip.IsPrivate()) || username == "" || len(username) > 64 {
		return nil, errObservation
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), ca) {
		return nil, errObservation
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.CheckSignatureFrom(cert) != nil {
		return nil, errObservation
	}
	value := password.CopyBytes()
	defer clear(value)
	if len(value) != 43 {
		return nil, errObservation
	}
	for _, b := range value {
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-' && b != '_' {
			return nil, errObservation
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	endpoint := address + ":27017"
	return options.Client().SetHosts([]string{endpoint}).SetDirect(true).
		SetReplicaSet(id.ReplicaSet).SetAppName(appName).
		SetAuth(options.Credential{AuthMechanism: "SCRAM-SHA-256", AuthSource: "admin", Username: username, Password: string(value), PasswordSet: true}).
		SetTLSConfig(&tls.Config{RootCAs: pool, ServerName: address, MinVersion: tls.VersionTLS12}).
		SetDialer(fixedDialer{endpoint}).SetConnectTimeout(5 * time.Second).SetServerSelectionTimeout(5 * time.Second).SetTimeout(5 * time.Second).
		SetMaxPoolSize(1).SetMinPoolSize(0).SetMaxConnecting(1).
		SetRetryReads(false).SetRetryWrites(false).SetMaxAdaptiveRetries(0).
		SetLoggerOptions(options.Logger().SetSink(discardLog{})), nil
}

type fixedDialer struct{ endpoint string }

func (d fixedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil || ctx.Err() != nil || network != "tcp" || address != d.endpoint {
		return nil, errObservation
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	return dialer.DialContext(ctx, "tcp", d.endpoint)
}

// Driver diagnostics can include server-returned text; suppress them even if
// driver logging is enabled through the environment. Public errors are static.
type discardLog struct{}

func (discardLog) Info(int, string, ...any)    {}
func (discardLog) Error(error, string, ...any) {}

// Progress distinguishes an unchanged heartbeat from an advancing one. Drift
// and regression are errors, not a reason to keep polling. This grants no
// backup or mutation authority.
func Progress(first, second Snapshot, started time.Time) (bool, error) {
	if first.RegistryID == "" || first.RegistryID != second.RegistryID || first.Node != second.Node || first.ReplicaSet != second.ReplicaSet || first.PBMVersion != second.PBMVersion || first.MongoVersion != second.MongoVersion || started.IsZero() || int64(first.Heartbeat.Seconds) < started.Unix() || first.Heartbeat.after(second.Heartbeat) || first.ClusterTime.after(second.ClusterTime) || !second.ObservedAt.After(first.ObservedAt) || second.ObservedAt.Sub(first.ObservedAt) > 60*time.Second {
		return false, errObservation
	}
	return second.Heartbeat.after(first.Heartbeat), nil
}
