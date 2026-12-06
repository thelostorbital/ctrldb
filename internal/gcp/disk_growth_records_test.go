// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"
)

func TestDiskGrowthRecordEncodingPreservesCanonicalIdentityAndRejectsDrift(t *testing.T) {
	newSource := func() *diskGrowthSource {
		return &diskGrowthSource{filesMu: &sync.Mutex{}, files: map[string][]byte{
			"record.json": []byte(`{"schema":"FictionalRecordV1"}`),
			"nil.json":    nil, "empty.json": {}, "escaped<&>.json": {0, 255, 1},
		}}
	}
	s := newSource()
	want, err := json.Marshal(s.files)
	if err != nil || s.sealRecords() != nil {
		t.Fatal("seal fixture", err)
	}
	got, err := s.recordsJSON()
	if err != nil || !bytes.Equal(got, want) || backupHash(got) != backupHash(want) {
		t.Fatal("canonical bytes or digest changed", err)
	}
	got[0] = '!'
	again, err := s.recordsJSON()
	if err != nil || !bytes.Equal(again, want) {
		t.Fatal("returned bytes alias the seal", err)
	}
	if s.sealRecords() == nil {
		t.Fatal("existing seal could be replaced")
	}
	for _, fault := range []string{"add", "delete", "rename", "bytes", "replace", "nil to empty", "empty to nil"} {
		t.Run(fault, func(t *testing.T) {
			candidate := newSource()
			if err := candidate.sealRecords(); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "add":
				candidate.files["extra.json"] = []byte(`{}`)
			case "delete":
				delete(candidate.files, "record.json")
			case "rename":
				candidate.files["renamed.json"] = candidate.files["record.json"]
				delete(candidate.files, "record.json")
			case "bytes":
				candidate.files["record.json"][0] = '!'
			case "replace":
				candidate.files["record.json"] = []byte(`{}`)
			case "nil to empty":
				candidate.files["nil.json"] = []byte{}
			case "empty to nil":
				candidate.files["empty.json"] = nil
			}
			if raw, err := candidate.recordsJSON(); err == nil || raw != nil {
				t.Fatal("changed evidence was re-encoded or accepted")
			}
		})
	}
	// Concurrent readers cannot populate or modify the seal.
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			raw, err := s.recordsJSON()
			if err != nil || !bytes.Equal(raw, want) {
				t.Error("concurrent canonical read", err)
			}
		})
	}
	readers.Wait()
	u := newSource()
	u.files["new.json"] = []byte(`{"new":true}`)
	want, err = json.Marshal(u.files)
	if err != nil {
		t.Fatal(err)
	}
	got, err = u.recordsJSON()
	if err != nil || !bytes.Equal(got, want) || u.sealedRecords != nil {
		t.Fatal("unsealed construction changed or was lazily sealed", err)
	}
	if _, err := (*diskGrowthSource)(nil).recordsJSON(); err == nil {
		t.Fatal("nil source accepted")
	}
	if (*diskGrowthSource)(nil).sealRecords() == nil || (&diskGrowthSource{}).sealRecords() == nil {
		t.Fatal("missing records sealed")
	}
}
