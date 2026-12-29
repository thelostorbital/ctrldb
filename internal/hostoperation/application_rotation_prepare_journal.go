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

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

var rotationPreparationNames = [...]string{
	"application-rotation.prepare.intent.json",
	"application-rotation.prepare.result.json",
	"application-rotation.credential.intent.json",
	"application-rotation.credential.result.json",
	"application-rotation.publish.intent.json",
	"application-rotation.publish.result.json",
}

const rotationPreparationRecordLimit = 128 << 10

type rotationPrepareIntentRecord struct {
	OwnerGeneration     string                                     `json:"ownerGeneration"`
	OwnerSHA256         string                                     `json:"ownerSHA256"`
	Schema              string                                     `json:"schema"`
	Request             ApplicationRotationRequest                 `json:"request"`
	RequestEnvelope     json.RawMessage                            `json:"requestEnvelope"`
	AuthorizationSHA256 string                                     `json:"authorizationSHA256"`
	Recovery            ApplicationRotationRecoveryObservation     `json:"recovery"`
	ControllerEvidence  ApplicationRotationControllerEvidence      `json:"controllerEvidence"`
	Desired             hostmongo.ApplicationRotationPreparation   `json:"desired"`
	Intent              hostmongo.ApplicationRotationPrepareIntent `json:"intent"`
	RecordedAt          time.Time                                  `json:"recordedAt"`
}
type rotationPreparedRecord struct {
	Schema       string                                `json:"schema"`
	IntentSHA256 string                                `json:"intentSHA256"`
	Prepared     hostmongo.ApplicationRotationPrepared `json:"prepared"`
	RecordedAt   time.Time                             `json:"recordedAt"`
}
type rotationCredentialIntentRecord struct {
	Schema           string    `json:"schema"`
	PreparedSHA256   string    `json:"preparedSHA256"`
	User             string    `json:"user"`
	Address          string    `json:"address"`
	CredentialSHA256 string    `json:"credentialSHA256"`
	RecordedAt       time.Time `json:"recordedAt"`
}
type rotationCredentialResultRecord struct {
	Schema       string                           `json:"schema"`
	IntentSHA256 string                           `json:"intentSHA256"`
	Proof        hostmongo.ApplicationAccessProof `json:"proof"`
	RecordedAt   time.Time                        `json:"recordedAt"`
}

// This state is created only by the retained session. Files cannot reconstruct
// it or supply authority after a crash. The credential stays in memory and is
// released on refusal/closure; it is never part of a journal record.
type rotationPreparationState struct {
	started              time.Time
	requestSHA256        string
	desired              hostmongo.ApplicationRotationPreparation
	configurationSHA256  string
	credentialSHA256     string
	credential           host.Secret
	intent               *hostmongo.ApplicationRotationPrepareIntent
	prepared             *hostmongo.ApplicationRotationPrepared
	publicationAttempted bool
	files                [len(rotationPreparationNames)]*enrollmentFileRecord
}

// check pins both content and inode for every acknowledged write. An absent,
// partial or unknown record is never interpreted as permission to retry.
func (p *rotationPreparationState) check(root *os.Root) error {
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
	seen := [len(rotationPreparationNames)]bool{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "application-rotation.") {
			continue
		}
		index := -1
		for i, name := range rotationPreparationNames {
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
		if missing || !seen[i] || len(file.data) == 0 || len(file.data) > rotationPreparationRecordLimit {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(rotationPreparationNames[i])
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, rotationPreparationNames[i], int64(len(file.data)))
		after, statErr := root.Lstat(rotationPreparationNames[i])
		if err != nil || statErr != nil || !os.SameFile(before, after) || !bytes.Equal(raw, file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}

// The session retains its native gate while calling this create-only writer.
// writeEnrollmentFileIdentity fsyncs the file and parent and verifies readback.
func (p *rotationPreparationState) write(root *os.Root, index int, value any) error {
	if p == nil || index < 0 || index >= len(p.files) || p.files[index] != nil || index > 0 && p.files[index-1] == nil || p.check(root) != nil {
		return ErrApplicationRotationRequest
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > rotationPreparationRecordLimit {
		return ErrApplicationRotationRequest
	}
	info, err := writeEnrollmentFileIdentity(root, rotationPreparationNames[index], raw)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	p.files[index] = &enrollmentFileRecord{data: raw, identity: info}
	return p.check(root)
}
