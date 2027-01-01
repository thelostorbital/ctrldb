// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func recoveryCopyObjects(n int) []provision.RecoveryObject {
	objects := make([]provision.RecoveryObject, n)
	for i := range objects {
		objects[i] = provision.RecoveryObject{Name: fmt.Sprintf("r1/object-%03d", i), Generation: "7", Size: "10", CRC32C: "AAAAAA=="}
	}
	return objects
}

func TestRecoveryCopiesEveryReviewedObjectOnce(t *testing.T) {
	var mu sync.Mutex
	sent := map[string]int{}
	objects := recoveryCopyObjects(50)
	copied, err := copyRecoveryObjects(t.Context(), objects, func(_ context.Context, o provision.RecoveryObject) (RestoreObject, error) {
		mu.Lock()
		defer mu.Unlock()
		sent[o.Name]++
		return RestoreObject{Bucket: "new-home", Name: o.Name, Size: o.Size, CRC32C: o.CRC32C, Generation: "9"}, nil
	})
	if err != nil || len(copied) != len(objects) || len(sent) != len(objects) {
		t.Fatal(len(copied), len(sent), err)
	}
	for i, c := range copied {
		if c.Name != objects[i].Name || sent[c.Name] != 1 {
			t.Fatal("order or repeat", i, c.Name, sent[c.Name])
		}
	}
}

func TestRecoveryCopyStopsAtTheFirstBadObject(t *testing.T) {
	for _, fault := range []string{"refused", "checksum", "size", "name"} {
		t.Run(fault, func(t *testing.T) {
			var mu sync.Mutex
			sent := 0
			copied, err := copyRecoveryObjects(t.Context(), recoveryCopyObjects(200), func(ctx context.Context, o provision.RecoveryObject) (RestoreObject, error) {
				mu.Lock()
				defer mu.Unlock()
				sent++
				if sent > 20 {
					// A live copy takes seconds. An instant one could finish the
					// whole list before the bad result has been looked at.
					mu.Unlock()
					<-ctx.Done()
					mu.Lock()
					return RestoreObject{}, ctx.Err()
				}
				c := RestoreObject{Name: o.Name, Size: o.Size, CRC32C: o.CRC32C}
				if sent == 20 {
					switch fault {
					case "refused":
						return RestoreObject{}, errors.New("refused")
					case "checksum":
						c.CRC32C = "BBBBBB=="
					case "size":
						c.Size = "11"
					case "name":
						c.Name += "x"
					}
				}
				return c, nil
			})
			if err == nil || sent > 20+recoveryCopies || len(copied) >= 200 {
				t.Fatal("copy continued after a bad object", sent, len(copied), err)
			}
		})
	}
}

func recoveryMetadataFixture(t *testing.T, id string, at time.Time, change func(*retentionPBMMetadata)) (RestoreObject, []byte) {
	t.Helper()
	last := retentionPBMTime{uint32(at.Unix()), 2}
	m := retentionPBMMetadata{Type: "logical", OPID: id, Name: "ctrldb-" + id, Status: "done", Compression: "s2", First: retentionPBMTime{last.T - 10, 1}, Last: last,
		Replsets: []retentionPBMMember{{Name: "rs0", Node: "lost-db.example.internal:27017", Status: "done", PBMVersion: "2.15.0", MongoVersion: "8.0.32"}}}
	if change != nil {
		change(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return RestoreObject{Bucket: "lost-dr", Name: "r1/ctrldb-" + id + ".pbm.json", Generation: "7", Size: "100", CRC32C: "AAAAAA==", TimeCreated: at.Add(time.Minute)}, raw
}

// recoveryBackupFixture is every file of one finished backup, shaped like a
// real one of the pinned PBM image (recorded 1 January 2027): an empty
// collection has no file, a time series is named after its view, and the
// oplog pieces join up from the first write to the last.
func recoveryBackupFixture(replica string, writes provision.RecoveryWrites) map[string][]byte {
	at := func(seconds, increment uint32) string {
		return time.Unix(int64(seconds), 0).UTC().Format("20060102150405") + "-" + fmt.Sprint(increment)
	}
	middle := at(writes.FirstSeconds+5, 9)
	return map[string][]byte{
		replica + "/metadata.json": []byte(`{"concurrent_collections":{"$numberInt":"1"},"version":"0.1","namespaces":[` +
			`{"db":"admin","collection":"pbmLockOp","metadata":"{}","type":"collection","crc":{"$numberLong":"0"},"size":{"$numberLong":"0"}},` +
			`{"db":"application","collection":"odd/name x","metadata":"{}","type":"collection","crc":{"$numberLong":"7"},"size":{"$numberLong":"33"}},` +
			`{"db":"application","collection":"orders","metadata":"{}","type":"collection","crc":{"$numberLong":"-7"},"size":{"$numberLong":"9000"}},` +
			`{"db":"application","collection":"system.buckets.ts","metadata":"{}","type":"timeseries","crc":{"$numberLong":"7"},"size":{"$numberLong":"300"}}]}`),
		replica + "/meta.pbm":                  []byte("meta"),
		replica + "/application.odd/name x.s2": []byte("odd"),
		replica + "/application.orders.s2":     bytes.Repeat([]byte("d"), 4096),
		replica + "/application.ts.s2":         []byte("ts"),
		replica + "/oplog/" + at(writes.FirstSeconds, writes.FirstIncrement) + "." + middle + ".s2": []byte("o1"),
		replica + "/oplog/" + middle + "." + at(writes.LastSeconds, writes.LastIncrement) + ".s2":   []byte("o2"),
	}
}

func TestRecoveryBackupNeedsEveryFile(t *testing.T) {
	writes := provision.RecoveryWrites{FirstSeconds: 1798801560, FirstIncrement: 11, LastSeconds: 1798801575, LastIncrement: 19}
	check := func(files map[string][]byte) (bool, error) {
		objects := []RestoreObject{{Name: "r1/ctrldb-other/rs0/application.orders.s2", Size: "4096"}}
		for name, data := range files {
			objects = append(objects, RestoreObject{Name: "r1/ctrldb-x/" + name, Size: fmt.Sprint(len(data))})
		}
		return recoveryBackupFiles(objects, "r1", "rs0", "ctrldb-x", writes, func(o RestoreObject) ([]byte, error) {
			return files[strings.TrimPrefix(o.Name, "r1/ctrldb-x/")], nil
		})
	}
	if ok, err := check(recoveryBackupFixture("rs0", writes)); !ok || err != nil {
		t.Fatal("a complete backup was refused", err)
	}
	// Each file PBM needs to restore was still on its way, or arrived empty.
	for name := range recoveryBackupFixture("rs0", writes) {
		if name == "rs0/meta.pbm" {
			continue // PBM's copy of the same metadata; a restore does not read it.
		}
		files := recoveryBackupFixture("rs0", writes)
		delete(files, name)
		if ok, err := check(files); ok || err != nil {
			t.Fatal(name, "is missing", ok, err)
		}
		files[name] = nil
		if ok, err := check(files); ok || err != nil {
			t.Fatal(name, "is empty", ok, err)
		}
	}
	for name, content := range map[string]string{"not JSON": "{", "no tables": `{"namespaces":[]}`, "a table without a name": `{"namespaces":[{"db":"application","size":{"$numberLong":"1"}}]}`} {
		files := recoveryBackupFixture("rs0", writes)
		files["rs0/metadata.json"] = []byte(content)
		if ok, err := check(files); ok || err == nil {
			t.Fatal(name, "accepted", ok, err)
		}
	}
}

func TestRecoveryChoosesTheNewestRestorableBackup(t *testing.T) {
	at := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	id := func(hours int) string {
		return fmt.Sprintf("%08x%016x", at.Add(time.Duration(hours)*time.Hour).Unix(), hours)
	}
	contents := map[string][]byte{}
	var objects []RestoreObject
	add := func(hours int, change func(*retentionPBMMetadata)) {
		o, raw := recoveryMetadataFixture(t, id(hours), at.Add(time.Duration(hours)*time.Hour), change)
		objects, contents[o.Name] = append(objects, o), raw
		last := uint32(at.Add(time.Duration(hours) * time.Hour).Unix())
		files := recoveryBackupFixture("rs0", provision.RecoveryWrites{FirstSeconds: last - 10, FirstIncrement: 1, LastSeconds: last, LastIncrement: 2})
		for _, name := range slices.Sorted(maps.Keys(files)) {
			data := RestoreObject{Name: strings.TrimSuffix(o.Name, ".pbm.json") + "/" + name, Size: fmt.Sprint(len(files[name]))}
			objects, contents[data.Name] = append(objects, data), files[name]
		}
	}
	add(0, nil)
	add(24, nil)
	add(48, func(m *retentionPBMMetadata) { m.Status = "running" })
	add(49, func(m *retentionPBMMetadata) { m.Namespaces = []string{"application.*"} })
	add(50, func(m *retentionPBMMetadata) { m.Replsets[0].Name = "other" })
	add(51, func(m *retentionPBMMetadata) { m.Compression = "gzip" })
	// The environment was lost while its newest backups were still on their way
	// to the second region: one lacks its last oplog piece, one all its files.
	add(72, nil)
	objects = objects[:len(objects)-1]
	add(73, nil)
	objects = objects[:len(objects)-len(recoveryBackupFixture("rs0", provision.RecoveryWrites{}))]
	read := func(o RestoreObject) ([]byte, error) { return contents[o.Name], nil }
	chosen, writes, member, err := chooseRecoveryBackup(objects, "r1", "rs0", "", read)
	if err != nil || chosen.Name != "ctrldb-"+id(24) || writes.LastIncrement != 2 || writes.FirstSeconds != writes.LastSeconds-10 || member.Node != "lost-db.example.internal:27017" {
		t.Fatal(chosen, writes, member.Node, err)
	}
	// Apply asks for the approved backup by name, also when a newer one exists.
	if named, _, _, err := chooseRecoveryBackup(objects, "r1", "rs0", "ctrldb-"+id(0), read); err != nil || named.Name != "ctrldb-"+id(0) {
		t.Fatal(named, err)
	}
	for name, test := range map[string]func() error{
		"no such backup": func() error {
			_, _, _, err := chooseRecoveryBackup(objects, "r1", "rs0", "ctrldb-"+strings.Repeat("f", 24), read)
			return err
		},
		"the approved backup is no longer complete": func() error {
			_, _, _, err := chooseRecoveryBackup(objects, "r1", "rs0", "ctrldb-"+id(72), read)
			return err
		},
		"metadata names another backup": func() error {
			_, _, _, err := chooseRecoveryBackup(objects[:1], "r1", "rs0", "", func(RestoreObject) ([]byte, error) { return contents["r1/ctrldb-"+id(24)+".pbm.json"], nil })
			return err
		},
		"unreadable": func() error {
			_, _, _, err := chooseRecoveryBackup(objects[:1], "r1", "rs0", "", func(RestoreObject) ([]byte, error) { return nil, errors.New("denied") })
			return err
		},
	} {
		if test() == nil {
			t.Fatal(name, "accepted")
		}
	}
}

func TestRecoveryPermitNamesTheReviewedBackupOnly(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	e := &environmentRecovery{source: provision.RecoverySource{Member: "lost-db.example.internal:27017", Backup: provision.RestoreBackup{Name: "ctrldb-0123456789abcdef01234567"}, OplogSeconds: 1000}, copied: "digest"}
	storage := hostoperation.PBMStorageProtectionRequest{ExpiresAt: now.Add(time.Hour)}
	for _, kind := range slices.Sorted(slices.Values([]string{"recover-catalog", "recover-data", "recover-accounts"})) {
		p, ok := e.permit(kind, storage, now, now.Add(time.Hour))
		if !ok || p.Kind != kind || p.BackupName != e.source.Backup.Name || p.SourceMember != e.source.Member || p.OplogSeconds != 1000 || !p.ValidUntil.Equal(now.Add(hostoperation.RestorePermitLifetime(kind))) {
			t.Fatal(kind, p, ok)
		}
		if p, ok := e.permit(kind, storage, now, now.Add(time.Hour), now.Add(time.Second)); !ok || !p.ValidUntil.Equal(now.Add(time.Second)) {
			t.Fatal(kind, "permit outlives the window it was issued in")
		}
		if _, ok := e.permit(kind, storage, now, now); ok {
			t.Fatal(kind, "permit issued in a closed window")
		}
	}
	e.copied = ""
	if _, ok := e.permit("recover-catalog", storage, now, now.Add(time.Hour)); ok {
		t.Fatal("permit issued before the copies were verified")
	}
}
