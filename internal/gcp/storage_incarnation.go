// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// rememberCreatedBucket accepts only the original insertion response, after
// its durable creation receipt has been written. Later same-name observations
// must never establish or replace this binding. It survives per-step sessions
// on the same client, including concurrent ownership heartbeats.
func (client *StorageClient) rememberCreatedBucket(state control.BucketState) error {
	if state.Generation <= 0 || !validStorageProviderTime(state.TimeCreated) ||
		state.Identity.Project == "" || state.Identity.Location == "" || !storageBucketNamePattern.MatchString(state.Identity.Name) {
		return storageError(StorageFailureIdentity, "original bucket incarnation")
	}
	client.incarnationMutex.Lock()
	defer client.incarnationMutex.Unlock()
	if previous, exists := client.incarnations[state.Identity.Name]; exists {
		if previous.Identity != state.Identity || previous.Generation != state.Generation || !previous.TimeCreated.Equal(state.TimeCreated) {
			return storageError(StorageFailureIdentity, "original bucket incarnation changed")
		}
		return nil
	}
	if client.incarnations == nil {
		client.incarnations = make(map[string]control.BucketDescriptor)
	}
	client.incarnations[state.Identity.Name] = control.BucketDescriptor{
		Identity: state.Identity, Generation: state.Generation, TimeCreated: state.TimeCreated,
	}
	return nil
}

// verifyRecordBucket brackets record I/O with checks of the original bucket.
// Object generation preconditions still protect each individual object. GCS
// does not make these bucket observations atomic with the object request; an
// observed change therefore leaves the operation ambiguous, never successful.
func (session *StorageSession) verifyRecordBucket(ctx context.Context, identity control.BucketIdentity) error {
	session.client.incarnationMutex.RLock()
	original, known := session.client.incarnations[identity.Name]
	session.client.incarnationMutex.RUnlock()
	if !known || original.Identity != identity {
		return storageError(StorageFailureIdentity, "record bucket lacks original creation evidence")
	}
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil {
		return err
	}
	if !exists || state.Identity != original.Identity || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) {
		return storageError(StorageFailureIdentity, "record bucket incarnation changed")
	}
	return nil
}
