// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type bucketCreationIntent struct {
	Schema          string                 `json:"schema"`
	Identity        control.BucketIdentity `json:"identity"`
	OperationID     string                 `json:"operationId"`
	StepID          string                 `json:"stepId"`
	Attempt         uint32                 `json:"attempt"`
	EnvelopeBinding string                 `json:"envelopeBindingSha256"`
	PlanHash        string                 `json:"planDocumentSha256"`
	RecordedAt      time.Time              `json:"recordedAt"`
}

type bucketCreationReceipt struct {
	Schema         string              `json:"schema"`
	IntentSHA256   string              `json:"intentSha256"`
	Original       control.BucketState `json:"original"`
	ResponseSHA256 string              `json:"responseSha256"`
	RecordedAt     time.Time           `json:"recordedAt"`
}

// Creation records are retained in the private work directory, unlike transient
// upload files. Exclusive creation prevents a retry from erasing an ambiguous
// dispatch. This records evidence only; it confers no cleanup authorization.
func (session *StorageSession) bucketCreationRecordName(identity control.BucketIdentity, suffix string) string {
	return filepath.Join(session.client.workDirectory, "bucket-"+session.authorization.OperationID+"-"+session.authorization.StepID+"-"+identity.Name+"-"+suffix+".json")
}

func (session *StorageSession) recordBucketCreationIntent(identity control.BucketIdentity) (string, error) {
	auth := session.authorization
	value := bucketCreationIntent{Schema: "ctrldb.ctrlboard.dev/bucket-create-intent/v1", Identity: identity,
		OperationID: auth.OperationID, StepID: auth.StepID, Attempt: auth.Attempt, EnvelopeBinding: auth.EnvelopeBindingSHA256,
		PlanHash: auth.PlanDocumentSHA256, RecordedAt: session.client.clock().UTC()}
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if err := writeBucketCreationRecord(session.bucketCreationRecordName(identity, "intent"), data); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (session *StorageSession) recordBucketCreationReceipt(identity control.BucketIdentity, state control.BucketState, original []byte, intentHash string) error {
	sum := sha256.Sum256(original)
	data, err := json.Marshal(bucketCreationReceipt{Schema: "ctrldb.ctrlboard.dev/bucket-create-receipt/v1",
		IntentSHA256: intentHash, Original: session.bindProject(state), ResponseSHA256: hex.EncodeToString(sum[:]), RecordedAt: session.client.clock().UTC()})
	if err != nil {
		return err
	}
	return writeBucketCreationRecord(session.bucketCreationRecordName(identity, "receipt"), data)
}

func writeBucketCreationRecord(path string, data []byte) error {
	failed := storageError(StorageFailureVerification, "durable bucket creation record")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return failed
	}
	// Keep even an incomplete record: its presence stops blind redispatch.
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return failed
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return failed
	}
	if err := file.Close(); err != nil {
		return failed
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return failed
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return failed
	}
	return nil
}
