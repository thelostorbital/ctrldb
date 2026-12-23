// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errBackupObservation = errors.New("PBM backup completion metadata unavailable or inconsistent")
var backupNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// BackupIdentity must come from the original command's durable dispatch record.
// Matching metadata alone cannot establish who created a backup.
type BackupIdentity struct{ Name, OperationID string }

func (b BackupIdentity) valid() bool {
	id, err := bson.ObjectIDFromHex(b.OperationID)
	return err == nil && !id.IsZero() && id.Hex() == b.OperationID && backupNamePattern.MatchString(b.Name)
}

// BackupSnapshot reports PBM's completed full logical-backup metadata. It is
// NOT a storage-object integrity check, restore proof or permission to release
// ownership. The operation owner must verify original command/process custody.
type BackupSnapshot struct {
	MetadataID          string    `json:"metadataId"`
	Name                string    `json:"name"`
	OperationID         string    `json:"operationId"`
	MetadataSHA256      string    `json:"metadataSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	FirstWrite          Timestamp `json:"firstWrite"`
	LastWrite           Timestamp `json:"lastWrite"`
	Size                int64     `json:"size"`
	StartedAt           time.Time `json:"startedAt"`
	CompletedAt         time.Time `json:"completedAt"`
	ObservedAt          time.Time `json:"observedAt"`
}

// ObservePBMBackup uses only hello and bounded majority reads through the fixed
// TLS loopback connection. It never invokes PBM cleanup, resync or retry APIs.
func ObservePBMBackup(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity) (snapshot BackupSnapshot, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() {
		return snapshot, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return snapshot, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return snapshot, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return snapshot, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = BackupSnapshot{}, errBackupObservation
		}
	}()
	return observePBMBackup(ctx, id, desired, backup, func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	})
}
func observePBMBackup(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (BackupSnapshot, error) {
	return observePBMBackupFrom(ctx, id, id.MemberDNS+":27017", desired, backup, command)
}

// ObserveCopiedPBMBackup reads, on an isolated restore target, the catalogue
// entry PBM's resync built for a backup that the source member wrote. It
// requires the entry's storage to equal the target's configured (copied)
// storage, so the restore can only read the operation's own copy.
func ObserveCopiedPBMBackup(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, backup BackupIdentity, sourceMember string) (snapshot BackupSnapshot, err error) {
	if ctx == nil || ctx.Err() != nil || !backup.valid() || !strings.HasSuffix(sourceMember, ":27017") || sourceMember == id.MemberDNS+":27017" {
		return snapshot, errBackupObservation
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return snapshot, errBackupObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return snapshot, errBackupObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return snapshot, errBackupObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			snapshot, err = BackupSnapshot{}, errBackupObservation
		}
	}()
	return observePBMBackupFrom(ctx, id, sourceMember, desired, backup, func(ctx context.Context, command bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), command)
	})
}

func observePBMBackupFrom(ctx context.Context, id Identity, node string, desired host.PBMStorageConfiguration, backup BackupIdentity, command func(context.Context, bson.D) (bson.Raw, error)) (BackupSnapshot, error) {
	fail := func() (BackupSnapshot, error) { return BackupSnapshot{}, errBackupObservation }
	if ctx == nil || ctx.Err() != nil || !id.valid() || !backup.valid() || command == nil {
		return fail()
	}
	first, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(first, id) != nil {
		return fail()
	}
	before, err := clusterClock(first, walltime.Now())
	if err != nil {
		return fail()
	}
	var results [2]bson.Raw
	for index := range 2 {
		if ctx.Err() != nil {
			return fail()
		}
		raw, err := command(ctx, backupFindCommand(backup))
		if err != nil {
			return fail()
		}
		results[index] = raw
	}
	last, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	now := walltime.Now()
	snapshot, err := parseBackupSnapshotFrom(results[1], last, id, node, desired, backup, now)
	previous, previousErr := parseBackupSnapshotFrom(results[0], last, id, node, desired, backup, now)
	after, clockErr := clusterClock(last, walltime.Now())
	if err != nil || previousErr != nil || previous != snapshot || clockErr != nil || before.after(after) {
		return fail()
	}
	return snapshot, nil
}

// Pinned against PBM v2.15.0 pbm/backup/types.go. Project storage destination
// fields explicitly: backup metadata also contains credentials, which this
// observer must never fetch. Include incompatible backup modes to reject them.
func backupFindCommand(backup BackupIdentity) bson.D {
	projection := bson.D{}
	fields := "_id name opid type compression status start_ts last_transition_ts first_write_ts last_write_ts size pbm_version mongodb_version fcv error src_backup nss shardRemap sel_users_and_roles store.type store.name store.profile store.gcs.bucket store.gcs.prefix replsets.name replsets.node replsets.status replsets.start_ts replsets.last_transition_ts replsets.first_write_ts replsets.last_write_ts replsets.error replsets.iscs replsets.configshard"
	for _, key := range strings.Fields(fields) {
		projection = append(projection, bson.E{Key: key, Value: 1})
	}
	return bson.D{{Key: "find", Value: "pbmBackups"}, {Key: "filter", Value: bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "name", Value: backup.Name}}, bson.D{{Key: "opid", Value: backup.OperationID}}}}}}, {Key: "projection", Value: projection}, {Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
}

func parseBackupSnapshot(raw, hello bson.Raw, id Identity, desired host.PBMStorageConfiguration, want BackupIdentity, now time.Time) (BackupSnapshot, error) {
	return parseBackupSnapshotFrom(raw, hello, id, id.MemberDNS+":27017", desired, want, now)
}

// emptyPBMError returns 1 for an empty "error" field, 0 for none and -1 for a
// message or non-string. PBM v2.15.0 sets "error" on every backup and
// replica-set state change (pbm/backup/query.go changeBackupState and
// ChangeRSState), empty on success. Live attempt 130: a completed backup
// carried error "" at both levels and the completion read refused it.
func emptyPBMError(doc map[string]bson.RawValue) int {
	value, present := doc["error"]
	switch {
	case !present:
		return 0
	case textIs(value, ""):
		return 1
	}
	return -1
}

// parseBackupSnapshotFrom checks a backup written by member node; on the
// source that is the observing member itself.
func parseBackupSnapshotFrom(raw, hello bson.Raw, id Identity, node string, desired host.PBMStorageConfiguration, want BackupIdentity, now time.Time) (BackupSnapshot, error) {
	fail := func() (BackupSnapshot, error) { return BackupSnapshot{}, errBackupObservation }
	expected, err := expectedPBMStorage(desired)
	if err != nil || !id.valid() || !want.valid() || now.IsZero() || verifyHello(hello, id) != nil {
		return fail()
	}
	clock, err := clusterClock(hello, now)
	if err != nil {
		return fail()
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmBackups") {
		return fail()
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := batch.Values()
	if err != nil || len(items) != 1 {
		return fail()
	}
	backup, err := subdocument(items[0], "_id name opid type compression status start_ts last_transition_ts first_write_ts last_write_ts size pbm_version mongodb_version fcv store replsets error")
	backupError := emptyPBMError(backup)
	if err != nil || backupError < 0 || len(backup) != 16+backupError || !textIs(backup["name"], want.Name) || !textIs(backup["opid"], want.OperationID) || !textIs(backup["type"], "logical") || !textIs(backup["compression"], "s2") || !textIs(backup["status"], "done") || !textIs(backup["pbm_version"], pbmVersion) || !textIs(backup["mongodb_version"], mongoVersion) || !textIs(backup["fcv"], "8.0") {
		return fail()
	}
	oid, ok := backup["_id"].ObjectIDOK()
	size, sizeOK := backup["size"].Int64OK()
	started, startOK := backup["start_ts"].Int64OK()
	completed, endOK := backup["last_transition_ts"].Int64OK()
	first, firstOK := timestamp(backup["first_write_ts"])
	last, lastOK := timestamp(backup["last_write_ts"])
	if !ok || oid.IsZero() || !sizeOK || size <= 0 || !startOK || !endOK || started <= 0 || completed < started || completed > now.Unix() || !firstOK || !lastOK || first.after(last) || last.after(clock) {
		return fail()
	}
	store, err := subdocument(backup["store"], "type gcs")
	if err != nil || len(store) != 2 || !textIs(store["type"], "gcs") {
		return fail()
	}
	gcs, err := subdocument(store["gcs"], "bucket prefix")
	configured := expected.Lookup("storage", "gcs").Document()
	if err != nil || len(gcs) != 2 || !gcs["bucket"].Equal(configured.Lookup("bucket")) || !gcs["prefix"].Equal(configured.Lookup("prefix")) {
		return fail()
	}
	sets, ok := backup["replsets"].ArrayOK()
	if !ok {
		return fail()
	}
	members, err := sets.Values()
	if err != nil || len(members) != 1 {
		return fail()
	}
	member, err := subdocument(members[0], "name node status start_ts last_transition_ts first_write_ts last_write_ts error")
	memberError := emptyPBMError(member)
	if err != nil || memberError < 0 || len(member) != 7+memberError || !textIs(member["name"], id.ReplicaSet) || !textIs(member["node"], node) || !textIs(member["status"], "done") {
		return fail()
	}
	rsStart, rsStartOK := member["start_ts"].Int64OK()
	rsEnd, rsEndOK := member["last_transition_ts"].Int64OK()
	if !rsStartOK || !rsEndOK || rsStart < started || rsEnd < rsStart || rsEnd > completed || !member["first_write_ts"].Equal(backup["first_write_ts"]) || !member["last_write_ts"].Equal(backup["last_write_ts"]) {
		return fail()
	}
	sum := sha256.Sum256(items[0].Document())
	return BackupSnapshot{oid.Hex(), want.Name, want.OperationID, hex.EncodeToString(sum[:]), desired.SHA256(), first, last, size, time.Unix(started, 0).UTC(), time.Unix(completed, 0).UTC(), now.UTC()}, nil
}
