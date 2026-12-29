// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
)

type diskGrowthRecordsSeal struct {
	files     map[string][]byte
	canonical string
}

// sealRecords is called only after the basis has loaded all original and
// recovery dependencies. It retains the existing JSON representation, not a
// new hash format. No seal is populated lazily during concurrent observations.
func (s *diskGrowthSource) sealRecords() error {
	if s == nil {
		return errDiskGrowthSource
	}
	defer s.lockFiles()()
	if len(s.files) == 0 || s.sealedRecords != nil {
		return errDiskGrowthSource
	}
	files := make(map[string][]byte, len(s.files))
	for name, raw := range s.files {
		files[name] = bytes.Clone(raw)
	}
	raw, err := json.Marshal(files)
	if err != nil {
		return err
	}
	s.sealedRecords = &diskGrowthRecordsSeal{files: files, canonical: string(raw)}
	return nil
}

// recordsJSON preserves json.Marshal(files) byte-for-byte. A sealed basis must
// still match every retained key and byte before its encoding can be reused.
// This checks only in-memory identity: callers must retain their fresh disk
// reads, authorization and time checks. Unsealed construction still encodes
// the current map; drift after sealing never falls back to a new encoding.
func (s *diskGrowthSource) recordsJSON() ([]byte, error) {
	if s == nil {
		return nil, errDiskGrowthSource
	}
	defer s.lockFiles()()
	seal := s.sealedRecords
	if seal == nil {
		return json.Marshal(s.files)
	}
	if len(s.files) != len(seal.files) {
		return nil, errDiskGrowthSource
	}
	for name, before := range seal.files {
		after, ok := s.files[name]
		// nil and empty bytes have distinct JSON encodings (null versus "").
		if !ok || (before == nil) != (after == nil) || !bytes.Equal(before, after) {
			return nil, errDiskGrowthSource
		}
	}
	return []byte(seal.canonical), nil
}
