// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const recoveryTestBackup = "ctrldb-0123456789abcdef01234567"

func recoveryTestChunk(from, to time.Time, startInc, endInc uint32) RecoveryObject {
	return RecoveryObject{Name: fmt.Sprintf("r1/pbmPitr/rs0/%s/%s-%d.%s-%d.oplog.s2", from.Format("20060102"), from.Format("20060102150405"), startInc, to.Format("20060102150405"), endInc), Generation: "7", Size: "10", CRC32C: "AAAAAA=="}
}

func recoveryTestStorage() (time.Time, RecoveryWrites, []RecoveryObject) {
	last := time.Date(2026, 12, 30, 11, 35, 20, 0, time.UTC)
	writes := RecoveryWrites{FirstSeconds: uint32(last.Unix()) - 15, FirstIncrement: 1, LastSeconds: uint32(last.Unix()), LastIncrement: 3}
	object := func(name string) RecoveryObject {
		return RecoveryObject{Name: name, Generation: "7", Size: "100", CRC32C: "AAAAAA=="}
	}
	return last, writes, []RecoveryObject{
		object("r1/" + recoveryTestBackup + ".pbm.json"),
		object("r1/" + recoveryTestBackup + "/rs0/metadata.json"),
		object("r1/" + recoveryTestBackup + "/rs0/application.orders.s2"),
		object("r1/ctrldb-ffffffffffffffffffffffff.pbm.json"),
		object("r1/ctrldb-ffffffffffffffffffffffff/rs0/metadata.json"),
		object("r1/.pbm.init"),
		recoveryTestChunk(last.Add(-20*time.Minute), last.Add(-5*time.Minute), 1, 1),
		recoveryTestChunk(last.Add(-5*time.Minute), last.Add(10*time.Minute), 1, 4),
		recoveryTestChunk(last.Add(10*time.Minute), last.Add(25*time.Minute), 4, 1),
		recoveryTestChunk(last.Add(25*time.Minute), last.Add(40*time.Minute), 1, 1),
	}
}

func TestRecoverySelectsTheBackupAndItsUnbrokenOplog(t *testing.T) {
	last, writes, objects := recoveryTestStorage()
	selected, oplog, err := SelectRecoveryObjects(objects, "r1", "rs0", recoveryTestBackup, writes, 0)
	if err != nil || oplog != uint32(last.Add(40*time.Minute).Unix()) || len(selected) != 6 {
		t.Fatalf("selected %d objects to %d: %v", len(selected), oplog, err)
	}
	if !slices.IsSortedFunc(selected, func(a, b RecoveryObject) int { return strings.Compare(a.Name, b.Name) }) {
		t.Fatal("selection is not in name order")
	}
	for _, o := range selected {
		if strings.Contains(o.Name, "ffffffff") || strings.HasSuffix(o.Name, ".pbm.init") || strings.Contains(o.Name, last.Add(-20*time.Minute).Format("20060102150405")) {
			t.Fatal("selected an object the recovery does not need", o.Name)
		}
	}
	// The order of the listing does not matter.
	slices.Reverse(objects)
	again, _, err := SelectRecoveryObjects(objects, "r1", "rs0", recoveryTestBackup, writes, 0)
	if err != nil || !slices.Equal(again, selected) {
		t.Fatal("selection depends on the listing order")
	}
	// Storage that kept growing still selects what was reviewed.
	grown := append(slices.Clone(objects), recoveryTestChunk(last.Add(40*time.Minute), last.Add(55*time.Minute), 1, 1))
	again, through, err := SelectRecoveryObjects(grown, "r1", "rs0", recoveryTestBackup, writes, oplog)
	if err != nil || through != oplog || !slices.Equal(again, selected) {
		t.Fatal("a later chunk changed the reviewed selection", through, err)
	}
	digest, total, err := RecoveryObjectsDigest(selected)
	if err != nil || len(digest) != 64 || total != 330 {
		t.Fatal(digest, total, err)
	}
}

func TestRecoveryNeverReachesPastAGap(t *testing.T) {
	last, writes, objects := recoveryTestStorage()
	for _, test := range []struct {
		name   string
		remove int
		want   time.Duration
		count  int
	}{
		{"last chunk missing", 9, 25 * time.Minute, 5},
		{"middle chunk missing", 8, 10 * time.Minute, 4},
		{"first chunk missing", 7, 0, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			selected, oplog, err := SelectRecoveryObjects(slices.Delete(slices.Clone(objects), test.remove, test.remove+1), "r1", "rs0", recoveryTestBackup, writes, 0)
			want := uint32(0)
			if test.want != 0 {
				want = uint32(last.Add(test.want).Unix())
			}
			if err != nil || oplog != want || len(selected) != test.count {
				t.Fatalf("%d objects to %d, want %d to %d: %v", len(selected), oplog, test.count, want, err)
			}
		})
	}
	// One increment missing between two chunks is a gap too.
	gapped := slices.Clone(objects)
	gapped[8] = recoveryTestChunk(last.Add(10*time.Minute), last.Add(25*time.Minute), 5, 1)
	if _, oplog, err := SelectRecoveryObjects(gapped, "r1", "rs0", recoveryTestBackup, writes, 0); err != nil || oplog != uint32(last.Add(10*time.Minute).Unix()) {
		t.Fatal("an increment gap was crossed", oplog, err)
	}
}

func TestRecoveryRefusesIncompleteOrUnknownStorage(t *testing.T) {
	_, writes, objects := recoveryTestStorage()
	for name, change := range map[string]func([]RecoveryObject) []RecoveryObject{
		"no metadata":   func(o []RecoveryObject) []RecoveryObject { return o[1:] },
		"no data":       func(o []RecoveryObject) []RecoveryObject { return slices.Delete(o, 1, 3) },
		"unknown chunk": func(o []RecoveryObject) []RecoveryObject { o[7].Name += ".tmp"; return o },
	} {
		if _, _, err := SelectRecoveryObjects(change(slices.Clone(objects)), "r1", "rs0", recoveryTestBackup, writes, 0); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, _, err := SelectRecoveryObjects(objects, "../r1", "rs0", recoveryTestBackup, writes, 0); err == nil {
		t.Fatal("prefix outside the bucket accepted")
	}
	selected, _, err := SelectRecoveryObjects(objects, "r1", "rs0", recoveryTestBackup, writes, 0)
	if err != nil {
		t.Fatal(err)
	}
	selected[1].Size = "300000000000"
	if _, _, err := RecoveryObjectsDigest(selected); err == nil {
		t.Fatal("a copy above the limit was accepted")
	}
}

func TestRecoverySourceIsCanonicalAndBounded(t *testing.T) {
	at := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	last := uint32(at.Add(-time.Hour).Unix())
	valid := RecoverySource{Schema: "DeploymentRecoverySourceV1", Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789012", Bucket: "example-dr", Prefix: "r1", ReplicaSet: "rs0", Member: "lost-db.example.internal:27017", MongoVersion: "8.0.32", PBMVersion: "2.15.0",
		Backup:            RestoreBackup{Name: recoveryTestBackup, MetadataObject: "r1/" + recoveryTestBackup + ".pbm.json", MetadataGeneration: "7", LastWriteSeconds: last, MetadataCreated: at.Add(-59 * time.Minute)},
		FirstWriteSeconds: last - 15, OplogSeconds: last + 2400, CopyObjects: 6, CopyBytes: 330, ObjectsSHA256: strings.Repeat("a", 64), CreatedAt: at, ValidUntil: at.Add(time.Hour)}
	encode := func(s RecoverySource) []byte {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	parsed, err := ParseRecoverySource(encode(valid))
	if err != nil || parsed != valid || parsed.RecoveryPoint() != time.Unix(int64(last)+2400, 0).UTC() {
		t.Fatal(parsed, err)
	}
	for name, change := range map[string]func(*RecoverySource){
		"schema":            func(s *RecoverySource) { s.Schema = "Other" },
		"bucket":            func(s *RecoverySource) { s.Bucket = "a/b" },
		"prefix":            func(s *RecoverySource) { s.Prefix = "r1/../r2" },
		"foreign metadata":  func(s *RecoverySource) { s.Backup.MetadataObject = "r2/" + recoveryTestBackup + ".pbm.json" },
		"point before base": func(s *RecoverySource) { s.OplogSeconds = last },
		"future point":      func(s *RecoverySource) { s.OplogSeconds = uint32(at.Add(time.Minute).Unix()) },
		"too much data":     func(s *RecoverySource) { s.CopyBytes = RecoveryCopyLimit + 1 },
		"long validity":     func(s *RecoverySource) { s.ValidUntil = at.Add(3 * time.Hour) },
	} {
		changed := valid
		change(&changed)
		if _, err := ParseRecoverySource(encode(changed)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, err := ParseRecoverySource(append(encode(valid), ' ')); err == nil {
		t.Fatal("non-canonical bytes accepted")
	}
}

func recoverySourceFor(t *testing.T, r Request) RecoverySource {
	t.Helper()
	var manifest struct {
		Spec struct {
			MongoDB struct {
				MajorLine  string `json:"majorLine"`
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
			PBM struct {
				Version string `json:"version"`
				Prefix  string `json:"prefix"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &manifest) != nil {
		t.Fatal("manifest")
	}
	m := manifest.Spec
	last := uint32(r.Now.Add(-time.Hour).Unix())
	return RecoverySource{Schema: "DeploymentRecoverySourceV1", Account: r.Account, Project: r.Configuration.Project(), ProjectNumber: "123456789012", Bucket: "lost-environment-dr", Prefix: m.PBM.Prefix, ReplicaSet: m.MongoDB.ReplicaSet, Member: "lost-db.example.internal:27017", MongoVersion: m.MongoDB.MajorLine + ".32", PBMVersion: m.PBM.Version,
		Backup:            RestoreBackup{Name: recoveryTestBackup, MetadataObject: m.PBM.Prefix + "/" + recoveryTestBackup + ".pbm.json", MetadataGeneration: "7", LastWriteSeconds: last, MetadataCreated: r.Now.Add(-59 * time.Minute)},
		FirstWriteSeconds: last - 15, OplogSeconds: last + 2400, CopyObjects: 6, CopyBytes: 330, ObjectsSHA256: strings.Repeat("a", 64), CreatedAt: r.Now.Add(-time.Minute), ValidUntil: r.Now.Add(time.Hour)}
}

func TestRecoveryPlanBindsTheReviewedSource(t *testing.T) {
	request, _ := requestFixture(t)
	ordinary, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, recovering, err := ordinary.RecoverySource(request.Now); recovering || err != nil {
		t.Fatal("an ordinary deployment recovers something", err)
	}
	source := recoverySourceFor(t, request)
	encode := func(s RecoverySource) json.RawMessage {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request.RecoverySource = encode(source)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(plan.JSON())
	if err != nil {
		t.Fatal("a saved recovery plan does not parse", err)
	}
	got, recovering, err := parsed.RecoverySource(request.Now)
	if err != nil || !recovering || got != source {
		t.Fatal(got, recovering, err)
	}
	review, err := parsed.Review(request.Now)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, step := range review.Steps {
		ids = append(ids, step.ID)
	}
	if at := slices.Index(ids, "recover-data"); at < 1 || ids[at-1] != "secure-host-stack" || ids[at+1] != "backup-and-pitr" {
		t.Fatal("recovery is not shown in the approved steps", ids)
	}
	before, err := ordinary.Review(request.Now)
	if err != nil || before.DocumentSHA256 == review.DocumentSHA256 {
		t.Fatal("the source is not part of the approved document")
	}
	for name, change := range map[string]func(*RecoverySource){
		"another account":      func(s *RecoverySource) { s.Account = "other@example.invalid" },
		"another project":      func(s *RecoverySource) { s.Project = "other-project" },
		"another replica set":  func(s *RecoverySource) { s.ReplicaSet = "rs9" },
		"another MongoDB line": func(s *RecoverySource) { s.MongoVersion = "7.0.1" },
		"another PBM version":  func(s *RecoverySource) { s.PBMVersion = "2.14.0" },
		"another backup prefix": func(s *RecoverySource) {
			s.Prefix = "r9"
			s.Backup.MetadataObject = "r9/" + recoveryTestBackup + ".pbm.json"
		},
		"the same VM name": func(s *RecoverySource) { s.Member = request.Configuration.Instance() + ".example.internal:27017" },
		"expired":          func(s *RecoverySource) { s.ValidUntil = request.Now },
		"from the future": func(s *RecoverySource) {
			s.CreatedAt, s.ValidUntil = request.Now.Add(time.Second), request.Now.Add(time.Hour)
		},
	} {
		changed := source
		change(&changed)
		request.RecoverySource = encode(changed)
		if _, err := Compile(request); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	// The new environment must not write into the storage it recovers from.
	for _, r := range review.Resources {
		if r.ID != "backup" && r.ID != "dr-backup" {
			continue
		}
		changed := source
		changed.Bucket = r.Name
		request.RecoverySource = encode(changed)
		if _, err := Compile(request); err == nil {
			t.Fatal("recovery from the new environment's own bucket accepted", r.ID)
		}
	}
}
