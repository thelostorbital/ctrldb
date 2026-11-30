// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	storage "google.golang.org/api/storage/v1"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Fixed argument templates. Callers supply only validated identities; no
// flag or verb is caller-provided and no delete verb exists in this file.

const (
	bucketDescribeProjection = "json(name,location,generation,metageneration,creation_time,default_storage_class,uniform_bucket_level_access,public_access_prevention,versioning_enabled,retention_period,retention_policy_is_locked,lifecycle_config,soft_delete_policy)"
	objectDescribeProjection = "json(name,bucket,generation,metageneration,size,crc32c_hash,timeCreated)"
	objectNameProjection     = "json(name)"
	iamPolicyProjection      = "json(bindings,etag)"
)

// DescribeBucket observes one approved bucket. Absence is reported only when
// the provider explicitly answers that the bucket does not exist.
func (session *StorageSession) DescribeBucket(ctx context.Context, name string) (control.BucketState, bool, error) {
	if err := session.admit(opDescribeBucket, name); err != nil {
		return control.BucketState{}, false, err
	}
	// A filtered list answers absence with an empty JSON array, so absence is
	// never inferred from a failed describe or from provider text.
	raw, err := session.googleCall(ctx, opDescribeBucket, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return session.client.googleIdentity.storageBucket(ctx, target, name)
	})
	if err != nil {
		return control.BucketState{}, false, err
	}
	state, exists, err := googleBucketState(raw, name, session.projectNumber)
	if err != nil || !exists {
		return control.BucketState{}, false, err
	}
	return session.bindProject(state), true, nil

}

// CreateAuditBucket creates the audit bucket with UBLA, enforced PAP, STANDARD
// class, and the explicit project and location, then enables versioning.
// Describe-before-create is the caller's duty; a create refusal followed by a
// bucket that is not observable in the project is the explicit global
// bucket-name conflict precondition failure, never an absence claim.
func (session *StorageSession) CreateAuditBucket(ctx context.Context, identity control.BucketIdentity) error {
	_, err := session.createAuditBucket(ctx, identity)
	return err
}

func (session *StorageSession) createAuditBucket(ctx context.Context, identity control.BucketIdentity) (control.BucketState, error) {
	var created control.BucketState
	if err := session.admit(opCreateAudit, identity.Name); err != nil {
		return created, err
	}
	if err := session.identity(identity); err != nil {
		return created, err
	}
	if identity.Name != session.auditBucket {
		return created, storageError(StorageFailureUnauthorized, "audit bucket identity")
	}
	err := session.googleCreateBucket(ctx, opCreateAudit, identity, true, &created)
	return created, err
}

// CreateControlBucket creates the mutable control bucket: UBLA, enforced PAP,
// STANDARD class, 30-day soft delete. Versioning is a separate EnableVersioning
// call so the executor can record the creation before converging it.
func (session *StorageSession) CreateControlBucket(ctx context.Context, identity control.BucketIdentity) error {
	_, err := session.createControlBucket(ctx, identity)
	return err
}

func (session *StorageSession) createControlBucket(ctx context.Context, identity control.BucketIdentity) (control.BucketState, error) {
	var created control.BucketState
	if err := session.admit(opCreateControl, identity.Name); err != nil {
		return created, err
	}
	if err := session.identity(identity); err != nil {
		return created, err
	}
	if identity.Name != session.controlBucket {
		return created, storageError(StorageFailureUnauthorized, "control bucket identity")
	}
	err := session.googleCreateBucket(ctx, opCreateControl, identity, false, &created)
	return created, err
}

// AuthorizedStep exposes the binding this session was authorized for.
func (session *StorageSession) AuthorizedStep() (string, string, string) {
	if session == nil {
		return "", "", ""
	}
	return session.authorization.EnvelopeBindingSHA256, session.authorization.OperationID, session.authorization.StepID
}

// EnableVersioning converges versioning on an approved bucket (K2 repair).
func (session *StorageSession) EnableVersioning(ctx context.Context, identity control.BucketIdentity) error {
	if err := session.admit(opEnableVersioning, identity.Name); err != nil {
		return err
	}
	if err := session.identity(identity); err != nil {
		return err
	}
	return session.googleEnableVersioning(ctx, identity.Name)

}

// ConfigureArchiveLifecycle sets the exact D-088 rule: SetStorageClass ARCHIVE
// after 365 days and no delete action.
func (session *StorageSession) ConfigureArchiveLifecycle(ctx context.Context, identity control.BucketIdentity) error {
	if err := session.admit(opLifecycle, identity.Name); err != nil {
		return err
	}
	if err := session.identity(identity); err != nil {
		return err
	}
	var lifecycle storage.BucketLifecycle
	if json.Unmarshal([]byte(auditLifecycleDocument), &lifecycle) != nil {
		return storageError(StorageFailureInvalid, "lifecycle document")
	}
	_, err := session.googleCall(ctx, opLifecycle, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageBucketPatch(ctx, target, identity.Name, &storage.Bucket{Lifecycle: &lifecycle},
			[]byte(`{"lifecycle":`+auditLifecycleDocument+`}`), 0)
	})
	return err

}

// UploadCreateOnly uploads content with if-generation-match=0 and returns the
// described object. An existing object yields the precondition failure.
func (session *StorageSession) UploadCreateOnly(ctx context.Context, identity control.BucketIdentity, object control.AuditObjectName, content []byte) (control.ObjectDescriptor, error) {
	return session.upload(ctx, opUploadCreateOnly, identity, object.String(), content, 0)
}

// UploadControlCreateOnly is UploadCreateOnly for a control-bucket object
// (K4 seeds).
func (session *StorageSession) UploadControlCreateOnly(ctx context.Context, identity control.BucketIdentity, object control.ControlObjectName, content []byte) (control.ObjectDescriptor, error) {
	return session.upload(ctx, opUploadCreateOnly, identity, object.String(), content, 0)
}

// UploadIfGenerationMatch replaces a control object only when its current
// generation equals expected (expected > 0). This is the K5 lock round-trip
// compare-and-swap primitive.
func (session *StorageSession) UploadIfGenerationMatch(ctx context.Context, identity control.BucketIdentity, object control.ControlObjectName, expected control.Generation, content []byte) (control.ObjectDescriptor, error) {
	if expected == 0 {
		return control.ObjectDescriptor{}, storageError(StorageFailureInvalid, "expected generation")
	}
	return session.upload(ctx, opUploadCAS, identity, object.String(), content, expected)
}

func (session *StorageSession) upload(ctx context.Context, operation storageOperation, identity control.BucketIdentity, object string, content []byte, expected control.Generation) (control.ObjectDescriptor, error) {
	if err := session.admit(operation, identity.Name); err != nil {
		return control.ObjectDescriptor{}, err
	}
	if err := session.identity(identity); err != nil {
		return control.ObjectDescriptor{}, err
	}
	if !storageObjectNamePattern.MatchString(object) || len(content) == 0 || len(content) > storageStdoutLimit {
		return control.ObjectDescriptor{}, storageError(StorageFailureInvalid, "object")
	}
	if err := session.admitObject(object); err != nil {
		return control.ObjectDescriptor{}, err
	}
	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return control.ObjectDescriptor{}, err
	}
	if _, err := session.googleCall(ctx, operation, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageSessionObjectWrite(ctx, target, identity.Name, object, content, expected)
	}); err != nil {
		return control.ObjectDescriptor{}, err
	}
	observed, exists, err := session.describeObject(ctx, identity, object)
	if err != nil {
		return control.ObjectDescriptor{}, err
	}
	if !exists || !observed.MatchesContent(content) {
		return control.ObjectDescriptor{}, storageError(StorageFailureSchema, "uploaded object verification")
	}
	return observed, nil

}

// DescribeObject returns generation, size, and CRC32C for one audit object.
func (session *StorageSession) DescribeObject(ctx context.Context, identity control.BucketIdentity, object control.AuditObjectName) (control.ObjectDescriptor, bool, error) {
	return session.describeObject(ctx, identity, object.String())
}

// ListAuditPrefix exhausts provider pagination for one lineage-bound typed
// prefix. It exposes no raw prefix, page token, delimiter, offset, or limit.
func (session *StorageSession) ListAuditPrefix(ctx context.Context, identity control.BucketIdentity, prefix control.TypedAuditPrefix) ([]string, error) {
	if err := session.admit(opListAuditPrefix, identity.Name); err != nil {
		return nil, err
	}
	if err := session.identity(identity); err != nil {
		return nil, err
	}
	value := prefix.String()
	operationBase := "operations/" + session.environment + "/" + session.authorization.OperationID + "/"
	if identity.Name != session.auditBucket || !strings.HasPrefix(value, operationBase) {
		return nil, storageError(StorageFailureUnauthorized, "typed audit prefix")
	}
	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return nil, err
	}
	var names []string
	if _, err := session.googleCall(ctx, opListAuditPrefix, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		var err error
		names, err = session.client.googleIdentity.storageObjectNames(ctx, target, identity.Name, value, 1<<20)
		return nil, err
	}); err != nil {
		return nil, err
	}
	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return nil, err
	}
	return names, nil

}

// DescribeControlObject is DescribeObject for a control-bucket object.
func (session *StorageSession) DescribeControlObject(ctx context.Context, identity control.BucketIdentity, object control.ControlObjectName) (control.ObjectDescriptor, bool, error) {
	return session.describeObject(ctx, identity, object.String())
}

func (session *StorageSession) describeObject(ctx context.Context, identity control.BucketIdentity, object string) (control.ObjectDescriptor, bool, error) {
	if err := session.admit(opDescribeObject, identity.Name); err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	if err := session.identity(identity); err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	if !storageObjectNamePattern.MatchString(object) {
		return control.ObjectDescriptor{}, false, storageError(StorageFailureInvalid, "object")
	}
	if err := session.admitObject(object); err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	// objects list on the exact URL answers absence with an empty JSON array.
	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	var described []byte
	raw, err := session.googleCall(ctx, opDescribeObject, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return session.client.googleIdentity.currentRecordMetadata(ctx, target, identity.Name, object)
	})
	if err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	described = raw

	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return control.ObjectDescriptor{}, false, err
	}
	return parseObjectDescriptor(described, identity.Name, object)
}

// ReadObject returns the exact bytes and descriptor of one audit object.
func (session *StorageSession) ReadObject(ctx context.Context, identity control.BucketIdentity, object control.AuditObjectName) ([]byte, control.ObjectDescriptor, bool, error) {
	return session.readObject(ctx, identity, object.String())
}

// ReadControlObject is ReadObject for a control-bucket object.
func (session *StorageSession) ReadControlObject(ctx context.Context, identity control.BucketIdentity, object control.ControlObjectName) ([]byte, control.ObjectDescriptor, bool, error) {
	return session.readObject(ctx, identity, object.String())
}

func (session *StorageSession) readObject(ctx context.Context, identity control.BucketIdentity, object string) ([]byte, control.ObjectDescriptor, bool, error) {
	if err := session.admit(opReadObject, identity.Name); err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}
	descriptor, exists, err := session.describeObject(ctx, identity, object)
	if err != nil || !exists {
		return nil, control.ObjectDescriptor{}, false, err
	}
	// The read is pinned to the described generation (gs://bucket/object#gen)
	// so a concurrent replacement cannot be mistaken for the described bytes.
	var content []byte
	content, err = session.googleCall(ctx, opReadObject, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return session.client.googleIdentity.storageSessionMedia(ctx, target, identity.Name, object, descriptor.Generation, session.client.commandTimeout)
	})
	if err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}

	if err := session.verifyRecordBucket(ctx, identity); err != nil {
		return nil, control.ObjectDescriptor{}, false, err
	}
	if !descriptor.MatchesContent(content) {
		return nil, control.ObjectDescriptor{}, false, storageError(StorageFailureSchema, "object bytes do not match the described checksum")
	}
	return content, descriptor, true, nil
}

// ConfigureRetention sets the (still unlocked) retention period.
func (session *StorageSession) ConfigureRetention(ctx context.Context, identity control.BucketIdentity, seconds int64) error {
	return session.configureRetention(ctx, identity, seconds, nil)
}

func (session *StorageSession) configureRetention(ctx context.Context, identity control.BucketIdentity, seconds int64, original *control.BucketState) error {
	if err := session.admit(opRetention, identity.Name); err != nil {
		return err
	}
	if err := session.identity(identity); err != nil {
		return err
	}
	if seconds != control.AuditRetentionSeconds || identity.Name != session.auditBucket {
		return storageError(StorageFailureUnauthorized, "retention period")
	}
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil {
		return err
	}
	if !exists || state.Identity != identity || state.Metageneration <= 0 || state.RetentionLocked || state.RetentionSeconds != 0 {
		return storageError(StorageFailurePrecondition, "retention configuration baseline")
	}
	if original != nil && (state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) || state.Identity != original.Identity) {
		return storageError(StorageFailurePrecondition, "retention configuration incarnation")
	}
	_, err = session.googleCall(ctx, opRetention, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageBucketPatch(ctx, target, identity.Name,
			&storage.Bucket{RetentionPolicy: &storage.BucketRetentionPolicy{RetentionPeriod: seconds}},
			[]byte(`{"retentionPolicy":{"retentionPeriod":"`+strconv.FormatInt(seconds, 10)+`"}}`), state.Metageneration)
	})
	return err

}

// LockRetention is the irreversible D-158 boundary and a separate call. The
// provider mutation carries the exact positive metageneration precondition;
// the preceding observation is validation, not a substitute for atomicity.
func (session *StorageSession) LockRetention(ctx context.Context, identity control.BucketIdentity, expectedMetageneration int64) error {
	return session.lockRetention(ctx, identity, expectedMetageneration, nil)
}

// lockRetention binds the verified lifecycle path to the original incarnation
// as well as the provider's atomic metageneration precondition.
func (session *StorageSession) lockRetention(ctx context.Context, identity control.BucketIdentity, expectedMetageneration int64, original *control.BucketState) error {
	if err := session.admit(opLockRetention, identity.Name); err != nil {
		return err
	}
	if err := session.identity(identity); err != nil {
		return err
	}
	if identity.Name != session.auditBucket || expectedMetageneration <= 0 {
		return storageError(StorageFailureUnauthorized, "retention lock target")
	}
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil {
		return err
	}
	if original != nil && (state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) || state.Identity != original.Identity) {
		return storageError(StorageFailurePrecondition, "retention bucket incarnation")
	}
	if !exists || state.Identity != identity || state.RetentionSeconds != control.AuditRetentionSeconds || state.RetentionLocked ||
		state.Metageneration != expectedMetageneration {
		return storageError(StorageFailurePrecondition, string(opLockRetention))
	}
	_, err = session.googleCall(ctx, opLockRetention, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageBucketLock(ctx, target, identity.Name, expectedMetageneration)
	})
	return err

}

// GetBindings returns the bucket's current conditional bindings.
func (session *StorageSession) GetBindings(ctx context.Context, identity control.BucketIdentity) ([]control.BucketBinding, error) {
	if err := session.admit(opGetIAM, identity.Name); err != nil {
		return nil, err
	}
	if err := session.identity(identity); err != nil {
		return nil, err
	}
	raw, err := session.googleCall(ctx, opGetIAM, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return session.client.googleIdentity.storageBucketPolicy(ctx, target, identity.Name)
	})
	if err != nil {
		return nil, err
	}
	projected, err := gcloudProjection(raw, iamPolicyProjection)
	if err != nil {
		return nil, storageError(StorageFailureSchema, "IAM policy JSON")
	}
	return parseBucketBindings(projected, identity.Name)

}

// AddBinding adds one validated resource-scoped conditional binding.
func (session *StorageSession) AddBinding(ctx context.Context, identity control.BucketIdentity, binding control.BucketBinding) error {
	return session.changeBinding(ctx, opAddBinding, "add-iam-policy-binding", identity, binding)
}

// RemoveBinding removes one validated binding. Callers must pass only
// bindings recorded as added by this operation (control.CompensationBindings).
func (session *StorageSession) RemoveBinding(ctx context.Context, identity control.BucketIdentity, binding control.BucketBinding) error {
	return session.changeBinding(ctx, opRemoveBinding, "remove-iam-policy-binding", identity, binding)
}

func (session *StorageSession) changeBinding(ctx context.Context, operation storageOperation, verb string, identity control.BucketIdentity, binding control.BucketBinding) error {
	if err := session.admit(operation, identity.Name); err != nil {
		return err
	}
	if err := session.identity(identity); err != nil {
		return err
	}
	if binding.Bucket != identity.Name {
		return storageError(StorageFailureUnauthorized, "binding bucket")
	}
	if err := control.ValidateBucketBindingShape(binding, session.auditBucket, session.controlBucket); err != nil {
		return storageError(StorageFailureUnauthorized, "binding shape")
	}
	if _, rendered := session.policy[binding]; !rendered {
		return storageError(StorageFailureUnauthorized, "binding is not in the rendered step policy")
	}
	_, err := session.googleCall(ctx, operation, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageBucketChangeBinding(ctx, target, identity.Name, binding, verb == "add-iam-policy-binding")
	})
	return err

}
