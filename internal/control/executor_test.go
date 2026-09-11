// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeStoragePort extends the audit fake with the control-bucket operations.
type fakeStoragePort struct {
	*fakeAuditBucket
	bindings    map[string][]BucketBinding
	binding     string
	operationID string
	stepID      string
}

func newFakeStoragePort(clock func() time.Time) *fakeStoragePort {
	return &fakeStoragePort{fakeAuditBucket: newFakeAuditBucket(clock), bindings: map[string][]BucketBinding{}}
}

func (fake *fakeStoragePort) CreateControlBucket(_ context.Context, identity BucketIdentity) error {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	if fake.globalTaken[identity.Name] || fake.buckets[identity.Name] != nil {
		fake.calls["create-conflict"]++
		return ErrBucketNameConflict
	}
	fake.buckets[identity.Name] = &BucketState{Identity: identity, UniformBucketLevelAccess: true, PublicAccessPrevention: PublicAccessPreventionEnforced,
		StorageClass: AuditStorageClass, Versioning: false, SoftDeleteSeconds: ControlSoftDeleteSeconds, Metageneration: 1, TimeCreated: fake.clock().UTC()}
	fake.objects[identity.Name] = map[string]fakeObject{}
	return fake.after("create-control-bucket")
}

func (fake *fakeStoragePort) AuthorizedStep() (string, string, string) {
	return fake.binding, fake.operationID, fake.stepID
}

func (fake *fakeStoragePort) EnableVersioning(_ context.Context, identity BucketIdentity) error {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	bucket := fake.buckets[identity.Name]
	if bucket == nil {
		return errors.New("fake: absent bucket")
	}
	bucket.Versioning = true
	bucket.Metageneration++
	return fake.after("enable-versioning")
}

func (fake *fakeStoragePort) GetBindings(_ context.Context, identity BucketIdentity) ([]BucketBinding, error) {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	if fake.buckets[identity.Name] == nil {
		return nil, errors.New("fake: absent bucket")
	}
	return append([]BucketBinding(nil), fake.bindings[identity.Name]...), nil
}

func (fake *fakeStoragePort) AddBinding(_ context.Context, identity BucketIdentity, binding BucketBinding) error {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	fake.bindings[identity.Name] = append(fake.bindings[identity.Name], binding)
	return fake.after("add-binding")
}

func (fake *fakeStoragePort) RemoveBinding(_ context.Context, identity BucketIdentity, binding BucketBinding) error {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	kept := fake.bindings[identity.Name][:0]
	for _, item := range fake.bindings[identity.Name] {
		if item != binding {
			kept = append(kept, item)
		}
	}
	fake.bindings[identity.Name] = kept
	return fake.after("remove-binding")
}

func (fake *fakeStoragePort) UploadControlCreateOnly(ctx context.Context, identity BucketIdentity, object ControlObjectName, content []byte) (ObjectDescriptor, error) {
	return fake.UploadCreateOnly(ctx, identity, AuditObjectName(object), content)
}

func (fake *fakeStoragePort) UploadIfGenerationMatch(_ context.Context, identity BucketIdentity, object ControlObjectName, expected Generation, content []byte) (ObjectDescriptor, error) {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	objects := fake.objects[identity.Name]
	stored, exists := objects[object.value]
	if !exists || stored.descriptor.Generation != expected {
		return ObjectDescriptor{}, fmt.Errorf("%w: %s", ErrPreconditionFailed, object.value)
	}
	fake.generation++
	descriptor := DescribeContent(content)
	descriptor.Generation = fake.generation
	descriptor.TimeCreated = fake.clock().UTC()
	objects[object.value] = fakeObject{descriptor: descriptor, content: append([]byte(nil), content...)}
	fake.calls["cas"]++
	return descriptor, nil
}

func (fake *fakeStoragePort) DescribeControlObject(ctx context.Context, identity BucketIdentity, object ControlObjectName) (ObjectDescriptor, bool, error) {
	return fake.DescribeObject(ctx, identity, AuditObjectName(object))
}

func (fake *fakeStoragePort) ReadControlObject(ctx context.Context, identity BucketIdentity, object ControlObjectName) ([]byte, ObjectDescriptor, bool, error) {
	return fake.ReadObject(ctx, identity, AuditObjectName(object))
}

func TestStorageExecutorRefusesEveryV2Intent(t *testing.T) {
	t.Parallel()
	envelope := fixtureEnvelope(t)
	clock := func() time.Time { return fixtureNow.Add(3 * time.Minute) }
	port := newFakeStoragePort(clock)
	executor, err := NewStorageExecutor(fixtureStateDirectory(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	port.binding, port.operationID = envelope.EnvelopeBindingSHA256(), envelope.OperationID()
	for _, intent := range envelope.Plan().Intents() {
		port.stepID = intent.StepID
		if _, err := executor.Execute(
			context.Background(),
			envelope,
			intent,
			port,
			StepContext{CompletedSteps: intent.Dependencies},
		); !errors.Is(err, ErrStepNotAdmitted) {
			t.Fatalf("Execute(%s) error = %v", intent.StepID, err)
		}
	}
	if len(port.calls) != 0 {
		t.Fatalf("refused V2 intents reached provider: %v", port.calls)
	}
}

func TestPortControlStoreGenerationSemantics(t *testing.T) {
	t.Parallel()
	envelope := fixtureEnvelope(t)
	current := fixtureNow.Add(3 * time.Minute)
	clock := func() time.Time { current = current.Add(time.Second); return current }
	port := newFakeStoragePort(clock)
	ctx := context.Background()
	controlBucket := BucketIdentity{Name: envelope.ControlBucket(), Project: envelope.Project(), Location: envelope.AuditBucketLocation()}
	port.seedBucket(controlBucket, nil)
	store := NewPortControlStore(port, controlBucket)
	if _, err := store.CompareAndSwap(ctx, HarnessStateObjectName(), 0, []byte("x")); !errors.Is(err, ErrInvalidStoreRequest) {
		t.Fatalf("CAS with zero generation error = %v", err)
	}
	if _, err := store.Read(ctx, HarnessStateObjectName()); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("absent read error = %v", err)
	}
}
