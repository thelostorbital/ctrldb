// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errStorageObservation = errors.New("PBM storage configuration unavailable or inconsistent")

// PBMStorageSnapshot verifies configuration only. It does not prove bucket
// identity, protection, connectivity, backup continuity, or a usable restore.
// The operation owner must also bind ConfigID and DocumentSHA256 to its write
// receipt and surround this read with original claim/process/input checks.
type PBMStorageSnapshot struct {
	ConfigID            string    `json:"configId"`
	DocumentSHA256      string    `json:"documentSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	ManifestSHA256      string    `json:"manifestSHA256"`
	Epoch               Timestamp `json:"epoch"`
	ClusterTime         Timestamp `json:"clusterTime"`
	ObservedAt          time.Time `json:"observedAt"`
}

// ObservePBMStorage brackets find with exact index verification over the pinned private
// transport as the heartbeat observer. It never calls PBM's mutating SDK.
func ObservePBMStorage(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration) (snapshot PBMStorageSnapshot, err error) {
	expected, err := expectedPBMStorage(desired)
	if err != nil {
		return snapshot, errStorageObservation
	}
	return observePBMStorageExpected(ctx, id, ca, password, desired, expected)
}

// ObservePausedPBMStorage is ObservePBMStorage while a recovery holds PITR
// off: the approved configuration with only pitr.enabled false. It must never
// satisfy a check that requires the approved configuration itself.
func ObservePausedPBMStorage(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration) (PBMPITRMaintenanceState, error) {
	expected, err := maintenancePBMProjection(desired, false)
	if err != nil {
		return PBMPITRMaintenanceState{}, errStorageObservation
	}
	snapshot, err := observePBMStorageExpected(ctx, id, ca, password, desired, expected)
	if err != nil {
		return PBMPITRMaintenanceState{}, err
	}
	return PBMPITRMaintenanceState{Storage: snapshot, Enabled: false}, nil
}

func observePBMStorageExpected(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, expected bson.Raw) (snapshot PBMStorageSnapshot, err error) {
	if ctx == nil || ctx.Err() != nil {
		return snapshot, errStorageObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return snapshot, errStorageObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return snapshot, errStorageObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = PBMStorageSnapshot{}, errStorageObservation
		}
	}()
	admin := client.Database("admin")
	first, err := pbmCommand(ctx, admin, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(first, id) != nil {
		return snapshot, errStorageObservation
	}
	before, err := clusterClock(first, walltime.Now())
	if err != nil {
		return snapshot, errStorageObservation
	}
	indexes, err := pbmCommand(ctx, admin, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return snapshot, errStorageObservation
	}
	result, err := pbmCommand(ctx, admin, pbmStorageFindCommand())
	if err != nil {
		return snapshot, errStorageObservation
	}
	indexes, err = pbmCommand(ctx, admin, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return snapshot, errStorageObservation
	}
	last, err := pbmCommand(ctx, admin, bson.D{{Key: "hello", Value: 1}})
	if err != nil || ctx.Err() != nil {
		return snapshot, errStorageObservation
	}
	snapshot, err = parsePBMStorageExpected(result, last, id, desired, expected, walltime.Now())
	if err != nil || before.after(snapshot.ClusterTime) {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	return snapshot, nil
}

func pbmStorageFindCommand() bson.D {
	// Empty filter detects extra/default/profile documents. Do not use FindOne
	// or filter profile:null, which would hide conflicting configuration state.
	// RunCommand ignores the client read concern; set majority on the wire so
	// an uncommitted configuration cannot satisfy post-write verification.
	return bson.D{{Key: "find", Value: "pbmConfig"}, {Key: "filter", Value: bson.D{}}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
}

func parsePBMStorage(result, hello bson.Raw, id Identity, desired host.PBMStorageConfiguration, now time.Time) (PBMStorageSnapshot, error) {
	expected, err := expectedPBMStorage(desired)
	if err != nil {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	return parsePBMStorageExpected(result, hello, id, desired, expected, now)
}

// Only package-owned maintenance code may provide a different exact projection.
// The ordinary observer always uses the original approved configuration above.
func parsePBMStorageExpected(result, hello bson.Raw, id Identity, desired host.PBMStorageConfiguration, expected bson.Raw, now time.Time) (PBMStorageSnapshot, error) {
	if verifyHello(hello, id) != nil {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	ct, err := clusterClock(hello, now)
	if err != nil {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	top, err := document(result, "cursor ok $clusterTime operationTime")
	if err != nil || !number(top["ok"], 1) {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	cursor, err := subdocument(top["cursor"], "firstBatch id ns")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmConfig") {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	items, err := batch.Values()
	if err != nil || len(items) != 1 {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	doc, err := subdocument(items[0], "_id storage pitr backup epoch")
	if err != nil || len(doc) != 5 {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	oid, ok := doc["_id"].ObjectIDOK()
	epoch, clockOK := timestamp(doc["epoch"])
	if !ok || oid.IsZero() || !clockOK || epoch.after(ct) {
		return PBMStorageSnapshot{}, errStorageObservation
	}
	for _, key := range []string{"storage", "pitr", "backup"} {
		actual, ok := doc[key].DocumentOK()
		if !ok || !samePBMDocument(actual, expected.Lookup(key).Document()) {
			return PBMStorageSnapshot{}, errStorageObservation
		}
	}
	sum := sha256.Sum256(items[0].Document())
	return PBMStorageSnapshot{oid.Hex(), hex.EncodeToString(sum[:]), desired.SHA256(), desired.ManifestRevision(), epoch, ct, now.UTC()}, nil
}

// Compare the complete pinned schema without normalizing provider values.
// Document field order is immaterial; types, presence, duplicates and unknown
// fields are not. The framing/duplicate checker also covers nested documents.
func samePBMDocument(actual, expected bson.Raw) bool {
	if validateBSON(actual, false, 0) != nil {
		return false
	}
	got, err := actual.Elements()
	want, wantErr := expected.Elements()
	if err != nil || wantErr != nil || len(got) != len(want) {
		return false
	}
	for _, field := range want {
		value, err := actual.LookupErr(field.Key())
		if err != nil || value.Type != field.Value().Type {
			return false
		}
		if value.Type == bson.TypeEmbeddedDocument {
			if !samePBMDocument(value.Document(), field.Value().Document()) {
				return false
			}
		} else if !value.Equal(field.Value()) {
			return false
		}
	}
	return true
}

// These BSON defaults were verified using config.Parse at PBM v2.15.0,
// commit 9641a911c853ecc79614816c0266cb53819cd5df. JSON unmarshalling into PBM's
// own Config would discard GCS credentials; this private projection does not.
func expectedPBMStorage(desired host.PBMStorageConfiguration) (bson.Raw, error) {
	data := desired.JSON()
	sum := sha256.Sum256(data)
	if len(data) == 0 || desired.SHA256() != hex.EncodeToString(sum[:]) || len(desired.ManifestRevision()) != 64 {
		return nil, errStorageObservation
	}
	var wire struct {
		Storage struct {
			GCS struct {
				Bucket string
				Prefix string
			}
		}
		PITR struct {
			Enabled      bool
			OplogSpanMin int64
		}
	}
	if json.Unmarshal(data, &wire) != nil {
		return nil, errStorageObservation
	}
	// Ordered documents keep the future approved write bytes stable. A map's
	// iteration order cannot be used for a durable operation digest.
	gcs := bson.D{
		{Key: "bucket", Value: wire.Storage.GCS.Bucket}, {Key: "prefix", Value: wire.Storage.GCS.Prefix},
		{Key: "credentials", Value: bson.D{
			{Key: "workloadIdentity", Value: true}, {Key: "clientEmail", Value: ""},
			{Key: "privateKey", Value: ""}, {Key: "hmacAccessKey", Value: ""}, {Key: "hmacSecret", Value: ""},
		}},
		{Key: "chunkSize", Value: int32(10485760)},
		{Key: "retryer", Value: bson.D{
			{Key: "backoffInitial", Value: int64(time.Second)}, {Key: "backoffMax", Value: int64(30 * time.Second)},
			{Key: "backoffMultiplier", Value: float64(2)}, {Key: "maxAttempts", Value: int32(5)},
			{Key: "chunkRetryDeadline", Value: int64(32 * time.Second)},
		}},
	}
	return bson.Marshal(bson.D{
		{Key: "storage", Value: bson.D{{Key: "type", Value: "gcs"}, {Key: "gcs", Value: gcs}}},
		{Key: "pitr", Value: bson.D{
			{Key: "enabled", Value: wire.PITR.Enabled}, {Key: "oplogSpanMin", Value: float64(wire.PITR.OplogSpanMin)}, {Key: "compression", Value: "s2"},
		}},
		{Key: "backup", Value: bson.D{
			{Key: "oplogSpanMin", Value: float64(0)}, {Key: "compression", Value: "s2"},
			{Key: "numParallelCollections", Value: int32(1)}, {Key: "numParallelFiles", Value: int32(0)},
		}},
	})
}
