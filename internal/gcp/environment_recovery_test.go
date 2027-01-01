// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
			copied, err := copyRecoveryObjects(t.Context(), recoveryCopyObjects(200), func(_ context.Context, o provision.RecoveryObject) (RestoreObject, error) {
				mu.Lock()
				defer mu.Unlock()
				sent++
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
	m := retentionPBMMetadata{Type: "logical", OPID: id, Name: "ctrldb-" + id, Status: "done", First: retentionPBMTime{last.T - 10, 1}, Last: last,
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
	}
	add(0, nil)
	add(24, nil)
	add(48, func(m *retentionPBMMetadata) { m.Status = "running" })
	add(49, func(m *retentionPBMMetadata) { m.Namespaces = []string{"application.*"} })
	add(50, func(m *retentionPBMMetadata) { m.Replsets[0].Name = "other" })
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
		"metadata names another backup": func() error {
			_, _, _, err := chooseRecoveryBackup(objects[:1], "r1", "rs0", "", func(RestoreObject) ([]byte, error) { return contents[objects[1].Name], nil })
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
