// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errRecoverySource = errors.New("second-region recovery source refused or unreadable")

// RecoverySourceOptions name the lost environment's second-region storage.
// They come from its manifest or its documentation; none of its records are
// needed.
type RecoverySourceOptions struct {
	Account, Project, Bucket, Prefix, ReplicaSet string
}

// ReviewRecoverySource reads the DR bucket of a lost environment and reviews
// what a new deployment can restore from it: its newest completed backup and
// the oplog that follows without a gap. It changes nothing.
func (c *ReadClient) ReviewRecoverySource(ctx context.Context, o RecoverySourceOptions) (provision.RecoverySource, []byte, error) {
	fail := func(step int, err error) (provision.RecoverySource, []byte, error) {
		return provision.RecoverySource{}, nil, stagedStep("recovery source", step, recoveryCause(err))
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail(1, nil)
	}
	source, _, err := c.observeRecoverySource(ctx, o, "", 0)
	if err != nil {
		return provision.RecoverySource{}, nil, err
	}
	source.CreatedAt = c.clock().UTC().Truncate(time.Second)
	source.ValidUntil = source.CreatedAt.Add(provision.RecoverySourceValidity)
	raw, err := json.Marshal(source)
	if err != nil {
		return fail(2, err)
	}
	parsed, err := provision.ParseRecoverySource(raw)
	if err != nil {
		return fail(3, err)
	}
	return parsed, raw, nil
}

func recoveryCause(err error) error {
	if err == nil {
		return errRecoverySource
	}
	return err
}

// observeRecoverySource lists the storage once and describes the recovery it
// supports. With a backup name it describes exactly that backup, and with
// through only the oplog up to that second, so apply can compare a fresh
// listing with the approved review.
func (c *ReadClient) observeRecoverySource(ctx context.Context, o RecoverySourceOptions, backup string, through uint32) (provision.RecoverySource, []provision.RecoveryObject, error) {
	fail := func(step int, err error) (provision.RecoverySource, []provision.RecoveryObject, error) {
		return provision.RecoverySource{}, nil, stagedStep("recovery source", step, recoveryCause(err))
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: o.Account, project: o.Project})
	if err != nil {
		return fail(4, err)
	}
	listed, err := c.listRestoreObjects(ctx, o.Account, o.Project, o.Bucket, o.Prefix+"/")
	if err != nil {
		return fail(5, err)
	}
	chosen, writes, member, err := chooseRecoveryBackup(listed, o.Prefix, o.ReplicaSet, backup, func(object RestoreObject) ([]byte, error) {
		return c.readRestoreObject(ctx, o.Account, o.Project, o.Bucket, o.Prefix+"/", object)
	})
	if err != nil {
		return fail(6, err)
	}
	objects := make([]provision.RecoveryObject, len(listed))
	for i, object := range listed {
		objects[i] = provision.RecoveryObject{Name: object.Name, Generation: object.Generation, Size: object.Size, CRC32C: object.CRC32C}
	}
	selected, oplog, err := provision.SelectRecoveryObjects(objects, o.Prefix, o.ReplicaSet, chosen.Name, writes, through)
	if err != nil {
		return fail(7, err)
	}
	digest, total, err := provision.RecoveryObjectsDigest(selected)
	if err != nil {
		return fail(8, err)
	}
	return provision.RecoverySource{Schema: "DeploymentRecoverySourceV1", Account: o.Account, Project: o.Project, ProjectNumber: common.projectNumber, Bucket: o.Bucket, Prefix: o.Prefix, ReplicaSet: o.ReplicaSet,
		Member: member.Node, MongoVersion: member.MongoVersion, PBMVersion: member.PBMVersion, Backup: chosen, FirstWriteSeconds: writes.FirstSeconds, OplogSeconds: oplog,
		CopyObjects: int64(len(selected)), CopyBytes: total, ObjectsSHA256: digest}, selected, nil
}

// chooseRecoveryBackup returns the named backup, or the newest one a recovery
// can restore, reading the metadata of at most eight. An unfinished, selective
// or foreign backup is passed over, and so is one whose files had not all
// reached this storage when the environment was lost; a malformed one refuses
// the review.
func chooseRecoveryBackup(objects []RestoreObject, prefix, replica, name string, read func(RestoreObject) ([]byte, error)) (provision.RestoreBackup, provision.RecoveryWrites, retentionPBMMember, error) {
	type candidate struct {
		object RestoreObject
		name   string
		oid    bson.ObjectID
	}
	fail := func(step int, err error) (provision.RestoreBackup, provision.RecoveryWrites, retentionPBMMember, error) {
		return provision.RestoreBackup{}, provision.RecoveryWrites{}, retentionPBMMember{}, stagedStep("recovery backup", step, recoveryCause(err))
	}
	var candidates []candidate
	for _, o := range objects {
		match := restoreMetadataName.FindStringSubmatch(o.Name)
		if match == nil || o.Name != prefix+"/"+match[1]+".pbm.json" || (name != "" && match[1] != name) {
			continue
		}
		oid, err := bson.ObjectIDFromHex(match[2])
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{o, match[1], oid})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].oid.Timestamp().After(candidates[j].oid.Timestamp()) })
	for i, k := range candidates {
		if i == 8 {
			break
		}
		raw, err := read(k.object)
		if err != nil {
			return fail(1, err)
		}
		var m retentionPBMMetadata
		if json.Unmarshal(raw, &m) != nil || m.Name != k.name || m.OPID != k.oid.Hex() {
			return fail(2, nil)
		}
		if m.Status != "done" || m.Type != "logical" || m.Error != "" || len(m.Namespaces) != 0 || m.Selective || m.SrcBackup != "" || len(m.ShardRemap) != 0 || len(m.Replsets) != 1 || m.Replsets[0].Name != replica || m.Replsets[0].Status != "done" || m.Last.T == 0 || m.First.T == 0 || m.Last.before(m.First) || m.Compression != "s2" {
			continue
		}
		writes := provision.RecoveryWrites{FirstSeconds: m.First.T, FirstIncrement: m.First.I, LastSeconds: m.Last.T, LastIncrement: m.Last.I}
		if complete, err := recoveryBackupFiles(objects, prefix, replica, k.name, writes, read); err != nil {
			return fail(4, err)
		} else if !complete {
			continue
		}
		return provision.RestoreBackup{Name: k.name, MetadataObject: k.object.Name, MetadataGeneration: k.object.Generation, LastWriteSeconds: m.Last.T, MetadataCreated: k.object.TimeCreated.UTC()}, writes, m.Replsets[0], nil
	}
	return fail(3, nil)
}

// recoveryBackupFiles reports whether every file of a finished backup reached
// this storage. Objects are replicated one by one in no fixed order, so the
// backup's own metadata does not prove that its data arrived. The dump's table
// list names each data file, and the oplog pieces must join up from the
// backup's first write to its last. (The size PBM records is no proof: it was
// 3 MB larger than the files of every complete backup measured.)
func recoveryBackupFiles(objects []RestoreObject, prefix, replica, name string, writes provision.RecoveryWrites, read func(RestoreObject) ([]byte, error)) (bool, error) {
	root := prefix + "/" + name + "/" + replica + "/"
	files := map[string]bool{}
	var list *RestoreObject
	for i, o := range objects {
		if file, ok := strings.CutPrefix(o.Name, root); ok && o.Size != "0" {
			files[file] = true
			if file == "metadata.json" {
				list = &objects[i]
			}
		}
	}
	if list == nil || !provision.RecoveryOplogJoins(files, writes) {
		return false, nil
	}
	raw, err := read(*list)
	if err != nil {
		return false, err
	}
	var tables struct {
		Namespaces []struct {
			DB         string `bson:"db"`
			Collection string `bson:"collection"`
			Size       int64  `bson:"size"`
		} `bson:"namespaces"`
	}
	if bson.UnmarshalExtJSON(raw, false, &tables) != nil || len(tables.Namespaces) == 0 {
		return false, errRecoverySource
	}
	for _, t := range tables.Namespaces {
		if t.DB == "" || t.Collection == "" || t.Size < 0 {
			return false, errRecoverySource
		}
		// PBM writes no file for an empty collection, and names a time series
		// after its view.
		if t.Size != 0 && !files[t.DB+"."+strings.TrimPrefix(t.Collection, "system.buckets.")+".s2"] {
			return false, nil
		}
	}
	return true, nil
}
