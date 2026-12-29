// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// Retirement has its own closed namespace. The preparation/publication journal
// keeps its original six-file inventory; every native session also checks this
// inventory, including when no retirement state has been acquired.
var rotationRetirementNames = [...]string{
	"application-retirement.intent.json",
	"application-retirement.result.json",
}

const rotationRetirementRecordLimit = 256 << 10

// Created only under retained native custody. No parser restores this state
// from files, and even a completed result does not authorize a new attempt.
// These records contain identity/evidence only, never credential payloads.
type rotationRetirementState struct {
	started             time.Time
	requestSHA256       string
	desired             hostmongo.ApplicationRotationRetirement
	configurationSHA256 string
	intent              *hostmongo.ApplicationRotationRetirementIntent
	retired             *hostmongo.ApplicationRotationRetired
	files               [len(rotationRetirementNames)]*enrollmentFileRecord
}

// check pins both content and inode for every acknowledged write. An absent,
// partial or unknown record is never interpreted as permission to retry.
func (p *rotationRetirementState) check(root *os.Root) error {
	if root == nil {
		return ErrApplicationRotationRequest
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrApplicationRotationRequest
	}
	entries, readErr := dir.ReadDir(2049)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 2048 {
		return ErrApplicationRotationRequest
	}
	seen := [len(rotationRetirementNames)]bool{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "application-retirement.") {
			continue
		}
		index := -1
		for i, name := range rotationRetirementNames {
			if entry.Name() == name {
				index = i
			}
		}
		if index < 0 || p == nil || p.files[index] == nil || seen[index] {
			return ErrApplicationRotationRequest
		}
		seen[index] = true
	}
	if p == nil {
		return nil
	}
	missing := false
	for i, file := range p.files {
		if file == nil {
			missing = true
			continue
		}
		if missing || !seen[i] || len(file.data) == 0 || len(file.data) > rotationRetirementRecordLimit {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(rotationRetirementNames[i])
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, rotationRetirementNames[i], int64(len(file.data)))
		after, statErr := root.Lstat(rotationRetirementNames[i])
		if err != nil || statErr != nil || !os.SameFile(before, after) || !bytes.Equal(raw, file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}

// The session retains its native gate while calling this create-only writer.
// writeEnrollmentFileIdentity fsyncs the file and parent and verifies readback.
func (p *rotationRetirementState) write(root *os.Root, index int, value any) error {
	if p == nil || index < 0 || index >= len(p.files) || p.files[index] != nil || index > 0 && p.files[index-1] == nil || p.check(root) != nil {
		return ErrApplicationRotationRequest
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > rotationRetirementRecordLimit {
		return ErrApplicationRotationRequest
	}
	info, err := writeEnrollmentFileIdentity(root, rotationRetirementNames[index], raw)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	p.files[index] = &enrollmentFileRecord{data: raw, identity: info}
	return p.check(root)
}
