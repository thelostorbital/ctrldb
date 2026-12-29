// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

const BootstrapCompletionSchemaV1 = "ctrldb.ctrlboard.dev/bootstrap-completion/v1"

// BootstrapCompletionV1 is the coordinator-owned final audit receipt. Parsing
// verifies integrity only; callers must reconstruct the referenced remote
// lineage before trusting its assertion of completion.
type BootstrapCompletionV1 struct {
	Schema          string                     `json:"schema"`
	Project         string                     `json:"project"`
	Environment     string                     `json:"environment"`
	OperationID     string                     `json:"operationId"`
	EnvelopeSHA256  string                     `json:"envelopeSha256"`
	Status          string                     `json:"status"`
	ReleaseResult   RecordRefV1                `json:"releaseResult"`
	ReleasedLock    ProviderObjectDescriptorV1 `json:"releasedLock"`
	ResultSHA256s   []string                   `json:"resultSha256s"`
	InventorySHA256 string                     `json:"inventorySha256"`
	RunbookSHA256   string                     `json:"runbookSha256"`
	RecordedAt      time.Time                  `json:"recordedAt"`
	RecordSHA256    string                     `json:"recordSha256"`
}

func (value *BootstrapCompletionV1) maximumBytes() int   { return 64 << 10 }
func (value *BootstrapCompletionV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapCompletionV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapCompletionV1) validateCore() error {
	releaseName, err := BootstrapResultObjectName(value.Environment, value.OperationID, "terminal-lock-release", 1)
	if err != nil || value.Schema != BootstrapCompletionSchemaV1 || !projectPattern.MatchString(value.Project) ||
		!sha256Pattern.MatchString(value.EnvelopeSHA256) || value.Status != string(domain.OperationComplete) ||
		!validRecordRef(value.ReleaseResult) || value.ReleaseResult.Name != releaseName.String() ||
		!validDescriptor(value.ReleasedLock) || !validUTC(value.RecordedAt) ||
		value.RecordedAt.Before(value.ReleaseResult.Descriptor.TimeCreated) || value.RecordedAt.Before(value.ReleasedLock.TimeCreated) ||
		!sha256Pattern.MatchString(value.InventorySHA256) || !sha256Pattern.MatchString(value.RunbookSHA256) ||
		len(value.ResultSHA256s) == 0 || len(value.ResultSHA256s) > 128 {
		return invalidBootstrapRecord("completion record")
	}
	seen := make(map[string]bool, len(value.ResultSHA256s))
	for _, hash := range value.ResultSHA256s {
		if !sha256Pattern.MatchString(hash) || seen[hash] {
			return invalidBootstrapRecord("completion result hashes")
		}
		seen[hash] = true
	}
	if value.ResultSHA256s[len(value.ResultSHA256s)-1] != value.ReleaseResult.RecordSHA256 {
		return invalidBootstrapRecord("completion release result")
	}
	return nil
}

func ParseBootstrapCompletionV1(encoded []byte) (BootstrapCompletionV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapCompletionV1{})
	if err != nil {
		return BootstrapCompletionV1{}, err
	}
	return *value, nil
}

// recordCompletion runs only after the terminal provider gates. Reconstruct
// again after the delegate returns to reject a changed lock or audit lineage.
// The final object is create-only; an ambiguous write never becomes success.
func (coordinator *BootstrapCoordinator) recordCompletion(ctx context.Context, expected BootstrapReconstruction) (RecordRefV1, error) {
	options := coordinator.options
	current, err := documentVerifiedBootstrap(ctx, options.Directory, options.AuditStore, options.ControlStore, options.Envelope, true)
	if err != nil || !equalCanonicalValue(current, expected) {
		return RecordRefV1{}, invalidBootstrapRecord("completion lineage changed")
	}
	if _, err := NewStateDirectory(options.Directory.Path()); err != nil {
		return RecordRefV1{}, err
	}
	base := "bootstrap-" + options.Envelope.OperationID + "-released"
	hashes := make([]string, 0, 2)
	for _, suffix := range []string{"-inventory.json", "-runbook.md"} {
		content, err := readPrivateFile(filepath.Join(options.Directory.Path(), base+suffix), maxBootstrapDocumentBytes)
		if err != nil {
			return RecordRefV1{}, err
		}
		digest := sha256.Sum256(content)
		hashes = append(hashes, hex.EncodeToString(digest[:]))
	}
	record := BootstrapCompletionV1{
		Schema: BootstrapCompletionSchemaV1, Project: options.Envelope.Project,
		Environment: options.Envelope.Environment, OperationID: options.Envelope.OperationID,
		EnvelopeSHA256: options.Envelope.EnvelopeSHA256, Status: string(domain.OperationComplete),
		ReleaseResult: current.ReleaseResult, ReleasedLock: current.FinalLock.Descriptor,
		InventorySHA256: hashes[0], RunbookSHA256: hashes[1], RecordedAt: options.Clock().UTC(),
		ResultSHA256s: make([]string, 0, len(current.Results)),
	}
	for _, result := range current.Results {
		record.ResultSHA256s = append(record.ResultSHA256s, result.RecordSHA256)
	}
	encoded, err := sealBootstrapRecord(&record)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := OperationRecordObjectName(record.Environment, record.OperationID)
	if err != nil {
		return RecordRefV1{}, err
	}
	descriptor, err := options.AuditStore.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := options.AuditStore.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("completion readback")
	}
	if _, err := ParseBootstrapCompletionV1(object.Content); err != nil {
		return RecordRefV1{}, err
	}
	if err := ctx.Err(); err != nil {
		return RecordRefV1{}, err
	}
	return RecordRefV1{Name: name.String(), Descriptor: ProviderDescriptor(descriptor), RecordSHA256: record.RecordSHA256}, nil
}
