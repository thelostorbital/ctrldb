// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"strconv"
	"strings"
	"testing"
	"time"
)

func retentionMetadataFixture() (retentionPBMMetadata, retentionObject, time.Time) {
	_, s, now := retentionStorageFixture()
	at := uint32(now.Add(-time.Hour).Unix())
	m := retentionPBMMetadata{Type: "logical", OPID: "aaaaaaaaaaaaaaaaaaaaaaaa", Name: "ctrldb-aaaaaaaaaaaaaaaaaaaaaaaa", Compression: "s2", Size: 100, Uncompressed: 100, PBMVersion: "2.15.0", MongoVersion: "8.0.32", FCV: "8.0", Start: int64(at) - 30, Completed: int64(at) + 30, First: retentionPBMTime{at - 20, 1}, Last: retentionPBMTime{at, 5}, Status: "done"}
	m.Store.Type = "gcs"
	m.Store.GCS.Bucket = "example-retention"
	m.Store.GCS.Prefix = "staging"
	m.Replsets = []retentionPBMMember{{Name: "rs0", Node: "example-vm.c.example-project.internal:27017", PBMVersion: "2.15.0", MongoVersion: "8.0.32", Status: "done", Start: m.Start, Completed: m.Completed, First: m.First, Last: m.Last}}
	o := s.Objects[0]
	o.Name = "staging/" + m.Name + ".pbm.json"
	o.TimeCreated = now.Format(time.RFC3339Nano)
	return m, o, now
}
func retentionMetadataBytes(t *testing.T, m retentionPBMMetadata, o retentionObject) ([]byte, retentionObject) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, retentionMetadataObject(raw, o)
}
func retentionMetadataObject(raw []byte, o retentionObject) retentionObject {
	o.Size = strconv.Itoa(len(raw))
	sum := make([]byte, 4)
	binary.BigEndian.PutUint32(sum, crc32.Checksum(raw, crc32.MakeTable(crc32.Castagnoli)))
	o.CRC32C = base64.StdEncoding.EncodeToString(sum)
	return o
}
func TestRetentionMetadataBindsExactObjectAndSupportedPBMShape(t *testing.T) {
	m, o, now := retentionMetadataFixture()
	raw, o := retentionMetadataBytes(t, m, o)
	b, err := parseRetentionMetadata(raw, o, "example-retention", "staging", "rs0", m.Replsets[0].Node, now)
	if err != nil || b.Name != m.Name || b.RestoreIncrement != 5 {
		t.Fatal(b, err)
	}
	_, s, _ := retentionStorageFixture()
	s.Objects = []retentionObject{o}
	data := o
	data.Name = "staging/" + m.Name + "/rs0/metadata.json"
	data.Size = "100"
	s.Objects = append(s.Objects, data)
	unknown := data
	unknown.Name = "historical/unclassified"
	s.Objects = append(s.Objects, unknown)
	snap, rest, err := classifyRetentionObjects(context.Background(), s, "staging", "rs0", m.Replsets[0].Node, now, func(context.Context, retentionObject) ([]byte, error) { return append([]byte(nil), raw...), nil })
	if err != nil || len(snap.Backups) != 1 || snap.Backups[0].Bytes != int64(len(raw))+100 || len(rest) != 1 || rest[0] != unknown.Name {
		t.Fatal(snap, rest, err)
	}
}
func TestRetentionMetadataRejectsTamperingAndIncompatibleBackups(t *testing.T) {
	for _, fault := range []string{"crc", "generation", "name", "bucket", "member", "version", "incremental", "selective", "pending", "future", "unknown", "alias", "duplicate", "credential"} {
		t.Run(fault, func(t *testing.T) {
			m, o, now := retentionMetadataFixture()
			member := m.Replsets[0].Node
			switch fault {
			case "name":
				m.Name = "other"
			case "bucket":
				m.Store.GCS.Bucket = "other-bucket"
			case "member":
				m.Replsets[0].Node = "other.invalid:27017"
			case "version":
				m.PBMVersion = "2.16.0"
			case "incremental":
				m.Type = "incremental"
			case "selective":
				m.Namespaces = []string{"app.users"}
			case "pending":
				m.Status = "running"
			case "future":
				m.Completed = now.Add(time.Hour).Unix()
			}
			raw, o := retentionMetadataBytes(t, m, o)
			switch fault {
			case "crc":
				o.CRC32C = "AAAAAA=="
			case "generation":
				o.TimeDeleted = now.Format(time.RFC3339)
			case "unknown":
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			case "alias":
				raw = []byte(strings.Replace(string(raw), `"type":`, `"Type":`, 1))
			case "duplicate":
				raw = append([]byte(`{"type":"logical",`), raw[1:]...)
			case "credential":
				raw = []byte(strings.Replace(string(raw), `"gcs":{`, `"gcs":{"credentials":{"privateKey":"fictional"},`, 1))
			}
			if fault == "unknown" || fault == "alias" || fault == "duplicate" || fault == "credential" {
				o = retentionMetadataObject(raw, o)
			}
			if _, err := parseRetentionMetadata(raw, o, "example-retention", "staging", "rs0", member, now); err == nil {
				t.Fatal("unsafe metadata accepted")
			}
		})
	}
}
func TestRetentionChunkPreservesLogicalTimestampIncrements(t *testing.T) {
	_, s, now := retentionStorageFixture()
	o := s.Objects[0]
	o.Name = "staging/pbmPitr/rs0/20261014/20261014110000-5.20261014110000-6.oplog.s2"
	c, err := parseRetentionChunk(o, "staging", "rs0", now)
	if err != nil || !c.Start.Equal(c.End) || c.StartIncrement != 5 || c.EndIncrement != 6 {
		t.Fatal(c, err)
	}
	for _, name := range []string{strings.Replace(o.Name, "rs0", "other", 1), strings.Replace(o.Name, "-6.", "-5.", 1), strings.Replace(o.Name, "20261014/", "20261013/", 1), strings.Replace(o.Name, "-5.", "-05.", 1)} {
		o.Name = name
		if _, err := parseRetentionChunk(o, "staging", "rs0", now); err == nil {
			t.Fatal("invalid PITR name accepted", name)
		}
	}
}
