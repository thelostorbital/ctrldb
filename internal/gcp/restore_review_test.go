// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func restoreBackupObjects(t *testing.T, statuses ...string) ([]RestoreObject, map[string][]byte) {
	t.Helper()
	base := time.Date(2026, 10, 10, 20, 30, 0, 0, time.UTC)
	var objects []RestoreObject
	contents := map[string][]byte{}
	for i, status := range statuses {
		at := base.Add(time.Duration(i) * 24 * time.Hour)
		oid := bson.NewObjectIDFromTimestamp(at)
		name := "ctrldb-" + oid.Hex()
		object := RestoreObject{Bucket: "example-home", Name: "r1/" + name + ".pbm.json", Size: "100", CRC32C: "AAAAAA==", Generation: "17000000000000" + string(rune('1'+i)), TimeCreated: at.Add(10 * time.Minute)}
		objects = append(objects, object)
		raw, _ := json.Marshal(map[string]any{"name": name, "opid": oid.Hex(), "type": "logical", "status": status, "last_write_ts": map[string]uint32{"T": uint32(at.Add(5 * time.Minute).Unix()), "I": 3}})
		contents[object.Name] = raw
	}
	objects = append(objects, RestoreObject{Bucket: "example-home", Name: "r1/2026-10-01T00:00:00Z.pbm.json", Size: "1", CRC32C: "A", Generation: "9", TimeCreated: base}, RestoreObject{Bucket: "example-home", Name: "r1/pbmPitr/rs/20261011/x.oplog.s2", Size: "1", CRC32C: "A", Generation: "8", TimeCreated: base})
	return objects, contents
}

func TestRestoreReviewChoosesNewestCompletedCtrlDBBackup(t *testing.T) {
	objects, contents := restoreBackupObjects(t, "done", "done", "error")
	reads := 0
	read := func(o RestoreObject) ([]byte, error) { reads++; return contents[o.Name], nil }
	got, err := chooseRestoreBackup(objects, "r1", read)
	if err != nil || got.MetadataObject != objects[1].Name || got.MetadataGeneration != objects[1].Generation || got.LastWriteSeconds == 0 || reads != 2 {
		t.Fatal("newest completed backup not chosen", got, err, reads)
	}
	if _, err := chooseRestoreBackup(objects, "r2", read); err == nil {
		t.Fatal("backup outside the reviewed prefix chosen")
	}
	none, noneContents := restoreBackupObjects(t, "error", "running")
	if _, err := chooseRestoreBackup(none, "r1", func(o RestoreObject) ([]byte, error) { return noneContents[o.Name], nil }); err == nil {
		t.Fatal("incomplete backups accepted")
	}
	for name, edit := range map[string]func(map[string]any){
		"foreign name": func(m map[string]any) { m["name"] = "ctrldb-" + bson.NewObjectID().Hex() },
		"foreign opid": func(m map[string]any) { m["opid"] = bson.NewObjectID().Hex() },
	} {
		objects, contents := restoreBackupObjects(t, "done")
		var meta map[string]any
		_ = json.Unmarshal(contents[objects[0].Name], &meta)
		edit(meta)
		contents[objects[0].Name], _ = json.Marshal(meta)
		if _, err := chooseRestoreBackup(objects, "r1", func(o RestoreObject) ([]byte, error) { return contents[o.Name], nil }); err == nil {
			t.Fatal("inconsistent metadata accepted", name)
		}
	}
	if _, err := chooseRestoreBackup(objects, "r1", func(RestoreObject) ([]byte, error) { return nil, errors.New("denied") }); err == nil {
		t.Fatal("unreadable metadata accepted")
	}
}

func TestRestoreStorageTargetsAreClosed(t *testing.T) {
	base := restoreStorageTarget{Account: "operator@example.invalid", Project: "example-project", Bucket: "example-project-ctrldb-home", Prefix: "r1/"}
	valid := []restoreStorageTarget{base, {Account: base.Account, Project: base.Project, Kind: "object", Bucket: base.Bucket, Prefix: base.Prefix, Name: "r1/a.pbm.json", Generation: "1"}, {Account: base.Account, Project: base.Project, Kind: "copy", Bucket: base.Bucket, Prefix: base.Prefix, Name: "r1/a", Generation: "1", Destination: "example-project-ctrldb-rst1a2b3c4d"}}
	valid[0].Kind = "objects"
	for _, target := range valid {
		if !target.valid() {
			t.Fatal("valid target refused", target)
		}
	}
	for name, edit := range map[string]func(*restoreStorageTarget){
		"escape":        func(t *restoreStorageTarget) { t.Name = "r1/../other" },
		"outside":       func(t *restoreStorageTarget) { t.Name = "r2/a" },
		"same bucket":   func(t *restoreStorageTarget) { t.Destination = t.Bucket },
		"no generation": func(t *restoreStorageTarget) { t.Generation = "" },
		"zero":          func(t *restoreStorageTarget) { t.Generation = "0" },
		"unknown kind":  func(t *restoreStorageTarget) { t.Kind = "delete" },
	} {
		target := valid[2]
		edit(&target)
		if target.valid() {
			t.Fatal("unsafe restore storage target accepted", name)
		}
	}
}

func TestRestoreCopyBucketAndGrantTargetsAreClosed(t *testing.T) {
	bucket := restoreStorageTarget{Account: "operator@example.invalid", Project: "example-project", Kind: "bucket", Bucket: "example-project-ctrldb-rst1a2b3c4d", Location: "us-central1", Labels: map[string]string{"managed-by": "ctrldb"}}
	grant := restoreStorageTarget{Account: "operator@example.invalid", Project: "example-project", Kind: "grant", Bucket: "example-project-ctrldb-rst1a2b3c4d", Member: "serviceAccount:ctrldb-rst-1a2b3c4d@example-project.iam.gserviceaccount.com"}
	if !bucket.valid() || !grant.valid() {
		t.Fatal("valid copy bucket or grant refused")
	}
	for name, target := range map[string]restoreStorageTarget{
		"source bucket": func() restoreStorageTarget { b := bucket; b.Bucket = "example-project-ctrldb-home"; return b }(),
		"bucket prefix": func() restoreStorageTarget { b := bucket; b.Prefix = "r1/"; return b }(),
		"bad label":     func() restoreStorageTarget { b := bucket; b.Labels = map[string]string{"Bad": "x"}; return b }(),
		"user member":   func() restoreStorageTarget { g := grant; g.Member = "user:x@example.com"; return g }(),
		"foreign project": func() restoreStorageTarget {
			g := grant
			g.Member = "serviceAccount:ctrldb-rst-1a2b3c4d@other-project.iam.gserviceaccount.com"
			return g
		}(),
		"source host": func() restoreStorageTarget {
			g := grant
			g.Member = "serviceAccount:ctrldb-host@example-project.iam.gserviceaccount.com"
			return g
		}(),
		"grant on home": func() restoreStorageTarget { g := grant; g.Bucket = "example-project-ctrldb-home"; return g }(),
		"read labels": func() restoreStorageTarget {
			g := grant
			g.Kind = "objects"
			g.Prefix = "r1/"
			g.Labels = map[string]string{"a": "b"}
			return g
		}(),
	} {
		if target.valid() {
			t.Fatal("unsafe restore storage mutation accepted", name)
		}
	}
}
