// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

func recordBucketFixture(t *testing.T) (*StorageClient, *gcloudStorageFake, *StorageSession, control.AuditObjectName) {
	t.Helper()
	client, fake := testStorageClient(t)
	session, err := client.Authorize(validStorageAuthorization("k1a-audit-handoff"),
		storageIntent("k1a-audit-handoff", bootstrap.IntentAuditBootstrap, "audit-bucket"),
		[]bootstrap.DesiredResource{storageResource("audit-bucket", storageTestAudit)}, storageTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := session.CreateAuditBucket(context.Background(), auditIdentity()); err != nil {
		t.Fatal(err)
	}
	name, err := control.BootstrapClaimObjectName("disposable-test", "op-0123456789abcdef", "k1a-audit-handoff", 1)
	if err != nil {
		t.Fatal(err)
	}
	return client, fake, session, name
}

func TestStorageRecordBucketRejectsMissingOrChangedOriginalBeforeIO(t *testing.T) {
	for _, fault := range []string{"missing evidence", "missing bucket", "generation", "creation time"} {
		t.Run(fault, func(t *testing.T) {
			client, fake, session, name := recordBucketFixture(t)
			switch fault {
			case "missing evidence":
				client.incarnations = nil
			case "missing bucket":
				delete(fake.buckets, storageTestAudit)
			case "generation":
				fake.buckets[storageTestAudit].state["generation"] = int64(1700000000000000002)
			case "creation time":
				fake.buckets[storageTestAudit].state["creation_time"] = "2026-09-09T12:06:00+0000"
			}
			before := len(fake.argv())
			if _, err := session.UploadCreateOnly(context.Background(), auditIdentity(), name, []byte(`{"fixture":true}`)); err == nil {
				t.Fatal("unsafe upload accepted")
			}
			if _, _, _, err := session.ReadObject(context.Background(), auditIdentity(), name); err == nil {
				t.Fatal("unsafe read accepted")
			}
			prefix, _ := control.BootstrapClaimsPrefix("disposable-test", "op-0123456789abcdef")
			if _, err := session.ListAuditPrefix(context.Background(), auditIdentity(), prefix); err == nil {
				t.Fatal("unsafe list accepted")
			}
			for _, call := range fake.argv()[before:] {
				if !strings.HasPrefix(call, "storage buckets list ") {
					t.Fatalf("record request dispatched: %s", call)
				}
			}
		})
	}
}

type recordBucketReplacementRunner struct {
	fake    *gcloudStorageFake
	prefix  string
	changed bool
}

func (boundary *recordBucketReplacementRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	result, err := boundary.fake.Run(ctx, request)
	if !boundary.changed && strings.HasPrefix(strings.Join(request.Arguments, " "), boundary.prefix) {
		boundary.fake.mutex.Lock()
		boundary.fake.buckets[storageTestAudit].state["generation"] = int64(1700000000000000002)
		boundary.fake.mutex.Unlock()
		boundary.changed = true
	}
	return result, err
}

func TestStorageRecordBucketRejectsReplacementDuringIO(t *testing.T) {
	for _, operation := range []string{"upload", "read", "list"} {
		t.Run(operation, func(t *testing.T) {
			client, fake, session, name := recordBucketFixture(t)
			content := []byte(`{"fixture":true}`)
			if _, err := session.UploadCreateOnly(context.Background(), auditIdentity(), name, content); err != nil {
				t.Fatal(err)
			}
			prefix := map[string]string{"upload": "storage cp ", "read": "storage cat ", "list": "storage objects list "}[operation]
			boundary := &recordBucketReplacementRunner{fake: fake, prefix: prefix}
			setStorageRunner(t, client, boundary)
			var err error
			switch operation {
			case "upload":
				name, _ = control.BootstrapClaimObjectName("disposable-test", "op-0123456789abcdef", "k1a-audit-handoff", 2)
				_, err = session.UploadCreateOnly(context.Background(), auditIdentity(), name, content)
			case "read":
				var bytes []byte
				bytes, _, _, err = session.ReadObject(context.Background(), auditIdentity(), name)
				if len(bytes) != 0 {
					t.Fatal("replacement returned record bytes")
				}
			case "list":
				prefix, _ := control.BootstrapClaimsPrefix("disposable-test", "op-0123456789abcdef")
				var names []string
				names, err = session.ListAuditPrefix(context.Background(), auditIdentity(), prefix)
				if len(names) != 0 {
					t.Fatal("replacement returned record names")
				}
			}
			if err == nil || !boundary.changed {
				t.Fatal("replacement was not rejected after dispatch", err)
			}
		})
	}
}

func TestStorageOriginalBucketCannotBeRebound(t *testing.T) {
	client, _, session, _ := recordBucketFixture(t)
	state, exists, err := session.DescribeBucket(context.Background(), storageTestAudit)
	if err != nil || !exists {
		t.Fatal(err)
	}
	if err := client.rememberCreatedBucket(state); err != nil {
		t.Fatal(err)
	}
	state.Generation++
	if err := client.rememberCreatedBucket(state); err == nil {
		t.Fatal("replacement rebound original identity")
	}
}

func TestStorageRecordBucketConcurrentSessions(t *testing.T) {
	client, _, session, _ := recordBucketFixture(t)
	state, exists, err := session.DescribeBucket(context.Background(), storageTestAudit)
	if err != nil || !exists {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for index := 0; index < 4; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for attempt := 0; attempt < 4; attempt++ {
				if err := client.rememberCreatedBucket(state); err != nil {
					t.Error(err)
					return
				}
				if err := session.verifyRecordBucket(context.Background(), auditIdentity()); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	workers.Wait()
}
