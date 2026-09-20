// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type bucketCreationResponseRunner struct {
	provider *gcloudStorageFake
	mode     string
	cancel   context.CancelFunc
}

func (bucketCreationResponseRunner) originalBucketResponseAvailable() bool { return true }

func (boundary bucketCreationResponseRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if err := ctx.Err(); err != nil {
		return runner.Result{}, err
	}
	result, err := boundary.provider.Run(ctx, request)
	if err != nil || !strings.HasPrefix(strings.Join(request.Arguments, " "), "storage buckets create ") {
		return result, err
	}
	switch boundary.mode {
	case "cancellation":
		boundary.cancel()
	case "missing":
		result.Stdout = nil // Actual gcloud create has no original descriptor.
	case "malformed":
		result.Stdout = []byte(`{}`)
	case "replacement":
		boundary.provider.mutex.Lock()
		boundary.provider.buckets[storageTestAudit].state["generation"] = int64(1700000000000000002)
		boundary.provider.mutex.Unlock()
	case "verification failure":
		boundary.provider.mutex.Lock()
		boundary.provider.failNext["storage buckets list"] = 1
		boundary.provider.mutex.Unlock()
	}
	return result, nil
}

func TestBucketCreateRequiresOriginalResponseBeforeFollowupMutation(t *testing.T) {
	for _, mode := range []string{"missing", "malformed", "replacement", "verification failure", "cancellation"} {
		t.Run(mode, func(t *testing.T) {
			client, provider := testStorageClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client.boundary = bucketCreationResponseRunner{provider: provider, mode: mode, cancel: cancel}
			session, err := client.Authorize(validStorageAuthorization("k1a-audit-handoff"),
				storageIntent("k1a-audit-handoff", bootstrap.IntentAuditBootstrap, "audit-bucket"),
				[]bootstrap.DesiredResource{storageResource("audit-bucket", storageTestAudit)}, storageTarget(t))
			if err != nil {
				t.Fatal(err)
			}
			err = session.CreateAuditBucket(ctx, auditIdentity())
			if !errors.Is(err, ErrStorageRejected) && !errors.Is(err, context.Canceled) {
				t.Fatalf("accepted unavailable or changed original identity: %v", err)
			}
			creates := 0
			for _, args := range provider.argv() {
				if strings.HasPrefix(args, "storage buckets create ") {
					creates++
				}
				if strings.HasPrefix(args, "storage buckets update ") {
					t.Fatal("mutated after unverified creation")
				}
			}
			if creates != 1 {
				t.Fatal("repeated ambiguous creation")
			}
			intentPath := session.bucketCreationRecordName(auditIdentity(), "intent")
			if info, err := os.Stat(intentPath); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("durable private intent missing", err)
			}
			receiptBytes, receiptErr := os.ReadFile(session.bucketCreationRecordName(auditIdentity(), "receipt"))
			if mode == "replacement" || mode == "verification failure" || mode == "cancellation" {
				var receipt bucketCreationReceipt
				if receiptErr != nil || json.Unmarshal(receiptBytes, &receipt) != nil || receipt.Original.Generation != 1700000000000000001 {
					t.Fatal("lost original creation evidence", receiptErr)
				}
			} else if !errors.Is(receiptErr, os.ErrNotExist) {
				t.Fatal("invented original evidence")
			}
			// Even if the name disappears later, the durable intent prevents
			// this operation from issuing an ambiguous create a second time.
			provider.mutex.Lock()
			delete(provider.buckets, storageTestAudit)
			provider.mutex.Unlock()
			if err := session.CreateAuditBucket(context.Background(), auditIdentity()); err == nil {
				t.Fatal("blind redispatch allowed")
			}
			creates = 0
			for _, args := range provider.argv() {
				if strings.HasPrefix(args, "storage buckets create ") {
					creates++
				}
			}
			if creates != 1 {
				t.Fatal("repeated creation after ambiguous result")
			}

		})
	}
}

// This wrapper exposes only ordinary process execution, like the current
// production boundary. It intentionally cannot claim original-response support.
type ordinaryBucketRunner struct{ runner.Runner }

func TestBucketCreationUnavailableTransportMakesNoProviderCall(t *testing.T) {
	client, provider := testStorageClient(t)
	client.boundary = ordinaryBucketRunner{Runner: provider}
	session, err := client.Authorize(validStorageAuthorization("k1a-audit-handoff"),
		storageIntent("k1a-audit-handoff", bootstrap.IntentAuditBootstrap, "audit-bucket"),
		[]bootstrap.DesiredResource{storageResource("audit-bucket", storageTestAudit)}, storageTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := session.CreateAuditBucket(context.Background(), auditIdentity()); !errors.Is(err, ErrStorageRejected) {
		t.Fatalf("ordinary process transport admitted: %v", err)
	}
	if len(provider.argv()) != 0 {
		t.Fatal("unsupported transport reached provider")
	}
}
