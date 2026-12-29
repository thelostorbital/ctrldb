// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type gcsSessionObject struct {
	generation int64
	content    []byte
}

// gcsSessionFake is Cloud Storage for the bootstrap storage session: bucket
// metadata in the requested projection, conditional patches, the retention
// lock, version 3 bucket policies and generation-conditioned objects.
type gcsSessionFake struct {
	t        *testing.T
	buckets  map[string]map[string]any
	objects  map[string]map[string]gcsSessionObject
	policies map[string]map[string]any
	labels   map[string]map[string]any
	next     int64
	log      []string
}

func newGCSSessionFake(t *testing.T) *gcsSessionFake {
	return &gcsSessionFake{t: t, buckets: map[string]map[string]any{}, objects: map[string]map[string]gcsSessionObject{},
		policies: map[string]map[string]any{}, labels: map[string]map[string]any{}, next: 100}
}

func (f *gcsSessionFake) reply(req *http.Request, status int, body any) (*http.Response, error) {
	raw, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
}

func (f *gcsSessionFake) failure(req *http.Request, code int) (*http.Response, error) {
	return f.reply(req, code, map[string]any{"error": map[string]any{"code": code, "message": "refused"}})
}

func (f *gcsSessionFake) objectMetadata(bucket, name string, object gcsSessionObject) map[string]any {
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], control.DescribeContent(object.content).CRC32C)
	return map[string]any{"bucket": bucket, "name": name, "generation": strconv.FormatInt(object.generation, 10), "metageneration": "1",
		"size": strconv.Itoa(len(object.content)), "crc32c": base64.StdEncoding.EncodeToString(crc[:]), "timeCreated": storageTestNow.Format(time.RFC3339Nano)}
}

func metagenerationOf(bucket map[string]any) int64 {
	n, _ := strconv.ParseInt(bucket["metageneration"].(string), 10, 64)
	return n
}

func (f *gcsSessionFake) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("X-Goog-User-Project") != storageTestProject || !strings.HasPrefix(req.Header.Get("Authorization"), "Bearer ") {
		f.t.Errorf("unbound storage request %s %s", req.Method, req.URL)
	}
	q := req.URL.Query()
	path := req.URL.Path
	f.log = append(f.log, req.Method+" "+path+"?"+req.URL.RawQuery)
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	parts := strings.Split(strings.TrimPrefix(path, "/storage/v1/b/"), "/")
	switch {
	case req.Method == http.MethodPost && path == "/storage/v1/b":
		var sent map[string]any
		_ = json.Unmarshal(body, &sent)
		name := sent["name"].(string)
		if f.buckets[name] != nil {
			return f.failure(req, 409)
		}
		f.labels[name] = sent["labels"].(map[string]any)
		bucket := map[string]any{"name": name, "location": strings.ToUpper(sent["location"].(string)), "projectNumber": "123456789",
			"generation": "1757419500123456", "metageneration": "1", "timeCreated": "2026-09-09T12:05:00.123Z", "storageClass": sent["storageClass"],
			"iamConfiguration": sent["iamConfiguration"]}
		if policy, ok := sent["softDeletePolicy"].(map[string]any); ok {
			bucket["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": policy["retentionDurationSeconds"], "effectiveTime": "2026-09-09T12:05:00.123Z"}
		} else {
			bucket["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "604800", "effectiveTime": "2026-09-09T12:05:00.123Z"}
		}
		f.buckets[name], f.objects[name] = bucket, map[string]gcsSessionObject{}
		f.policies[name] = map[string]any{"kind": "storage#policy", "resourceId": "projects/_/buckets/" + name, "version": 1, "etag": "CAE="}
		return f.reply(req, 200, bucket)
	case len(parts) == 1 && req.Method == http.MethodGet:
		if f.buckets[parts[0]] == nil {
			return f.failure(req, 404)
		}
		return f.reply(req, 200, f.buckets[parts[0]])
	case len(parts) == 1 && req.Method == http.MethodPatch:
		bucket := f.buckets[parts[0]]
		if match := q.Get("ifMetagenerationMatch"); match != "" && match != bucket["metageneration"] {
			return f.failure(req, 412)
		}
		var patch map[string]any
		_ = json.Unmarshal(body, &patch)
		for key, value := range patch {
			if key == "retentionPolicy" {
				value = map[string]any{"retentionPeriod": value.(map[string]any)["retentionPeriod"], "isLocked": false}
			}
			bucket[key] = value
		}
		bucket["metageneration"] = strconv.FormatInt(metagenerationOf(bucket)+1, 10)
		return f.reply(req, 200, bucket)
	case len(parts) == 2 && parts[1] == "lockRetentionPolicy" && req.Method == http.MethodPost:
		bucket := f.buckets[parts[0]]
		if len(body) != 0 || q.Get("ifMetagenerationMatch") != bucket["metageneration"] {
			return f.failure(req, 412)
		}
		bucket["retentionPolicy"].(map[string]any)["isLocked"] = true
		bucket["metageneration"] = strconv.FormatInt(metagenerationOf(bucket)+1, 10)
		return f.reply(req, 200, bucket)
	case len(parts) == 2 && parts[1] == "iam" && req.Method == http.MethodGet:
		return f.reply(req, 200, f.policies[parts[0]])
	case len(parts) == 2 && parts[1] == "iam" && req.Method == http.MethodPut:
		var sent map[string]any
		_ = json.Unmarshal(body, &sent)
		if sent["etag"] != f.policies[parts[0]]["etag"] {
			return f.failure(req, 412)
		}
		f.next++
		sent["etag"] = fmt.Sprintf("CA%d=", f.next)
		f.policies[parts[0]] = sent
		return f.reply(req, 200, sent)
	case len(parts) == 2 && parts[1] == "o" && req.Method == http.MethodGet:
		names := []string{}
		for name := range f.objects[parts[0]] {
			if strings.HasPrefix(name, q.Get("prefix")) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		items := []any{}
		for _, name := range names {
			items = append(items, map[string]any{"name": name})
		}
		return f.reply(req, 200, map[string]any{"items": items})
	case len(parts) >= 3 && parts[1] == "o" && req.Method == http.MethodGet:
		name := strings.Join(parts[2:], "/")
		object, ok := f.objects[parts[0]][name]
		if !ok {
			return f.failure(req, 404)
		}
		if q.Get("alt") == "media" {
			if q.Get("generation") != strconv.FormatInt(object.generation, 10) {
				return f.failure(req, 404)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(object.content)), Request: req}, nil
		}
		return f.reply(req, 200, f.objectMetadata(parts[0], name, object))
	case req.Method == http.MethodPost && strings.HasPrefix(path, "/upload/storage/v1/b/"):
		bucket := strings.TrimSuffix(strings.TrimPrefix(path, "/upload/storage/v1/b/"), "/o")
		_, params, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		part, _ := reader.NextPart()
		var head struct{ Name string }
		_ = json.NewDecoder(part).Decode(&head)
		part, _ = reader.NextPart()
		content, _ := io.ReadAll(part)
		current := f.objects[bucket][head.Name]
		if q.Get("ifGenerationMatch") != strconv.FormatInt(current.generation, 10) {
			return f.failure(req, 412)
		}
		f.next++
		f.objects[bucket][head.Name] = gcsSessionObject{generation: f.next, content: content}
		metadata := f.objectMetadata(bucket, head.Name, f.objects[bucket][head.Name])
		metadata["contentType"] = "application/json"
		return f.reply(req, 200, metadata)
	}
	f.t.Errorf("unexpected storage request %s %s", req.Method, req.URL)
	return nil, errors.New("unbound")
}

func googleStorageClient(t *testing.T, fake *gcsSessionFake) (*StorageClient, *gcloudStorageFake) {
	t.Helper()
	client, legacy := testStorageClient(t)
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", storageTestAccount), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "storage.googleapis.com" {
			return fake.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	client.googleIdentity = r
	return client, legacy
}

func TestGoogleStorageSessionDrivesTheAuditHandoffEndToEnd(t *testing.T) {
	fake := newGCSSessionFake(t)
	client, legacy := googleStorageClient(t, fake)
	target := storageTarget(t)
	k1a, err := client.Authorize(validStorageAuthorization("k1a-audit-handoff"), storageIntent("k1a-audit-handoff", bootstrap.IntentAuditBootstrap, "audit-bucket"),
		[]bootstrap.DesiredResource{storageResource("audit-bucket", storageTestAudit)}, target)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := control.NewStateDirectory(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	envelope := storageTestEnvelope(t)
	ticks := storageTestNow
	clock := func() time.Time { ticks = ticks.Add(time.Second); return ticks }
	handoff, err := control.NewAuditHandoff(directory, k1a, clock)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	status, err := handoff.Bootstrap(ctx, envelope)
	if err != nil || status.Phase != control.PhaseHandoffVerified || status.Envelope.Generation == 0 {
		t.Fatalf("Bootstrap() = %#v, %v\n%v", status, err, fake.log)
	}
	bucket := fake.buckets[storageTestAudit]
	iam := bucket["iamConfiguration"].(map[string]any)
	if bucket["storageClass"] != "STANDARD" || iam["publicAccessPrevention"] != "enforced" || iam["uniformBucketLevelAccess"].(map[string]any)["enabled"] != true ||
		fake.labels[storageTestAudit]["ctrldb-operation"] != validStorageAuthorization("k1a-audit-handoff").OperationID {
		t.Fatal("audit bucket created without the fixed settings", bucket)
	}
	k1b, err := client.Authorize(validStorageAuthorization("k1b-audit-retention-lock"), storageIntent("k1b-audit-retention-lock", bootstrap.IntentAuditRetention, "audit-bucket"),
		[]bootstrap.DesiredResource{storageResource("audit-bucket", storageTestAudit)}, target)
	if err != nil {
		t.Fatal(err)
	}
	lockHandoff, _ := control.NewAuditHandoff(directory, k1b, clock)
	locked, err := lockHandoff.LockRetention(ctx, envelope)
	if err != nil || !locked.RetentionLocked {
		t.Fatalf("LockRetention() = %#v, %v\n%v", locked, err, fake.log)
	}
	retention := bucket["retentionPolicy"].(map[string]any)
	if retention["retentionPeriod"] != "31536000" || retention["isLocked"] != true || bucket["versioning"].(map[string]any)["enabled"] != true {
		t.Fatal("final audit bucket", bucket)
	}
	locks, creates := 0, 0
	for _, line := range fake.log {
		if strings.Contains(line, "/lockRetentionPolicy?") {
			locks++
			if !strings.Contains(line, "ifMetagenerationMatch=") {
				t.Fatal("unconditional lock", line)
			}
		}
		if strings.HasPrefix(line, "POST /storage/v1/b?") {
			creates++
		}
		if strings.Contains(line, storageTestControl) {
			t.Fatal("audit steps touched the control bucket", line)
		}
	}
	uploads, reads, retentionPatches, versioningPatches := 0, 0, 0, 0
	for _, line := range fake.log {
		switch {
		case strings.HasPrefix(line, "POST /upload/storage/v1/b/"+storageTestAudit+"/o?") && strings.Contains(line, "ifGenerationMatch=0"):
			uploads++
		case strings.Contains(line, "alt=media") && strings.Contains(line, "generation="):
			reads++
		case strings.HasPrefix(line, "PATCH ") && strings.Contains(line, "ifMetagenerationMatch="):
			retentionPatches++
		case strings.HasPrefix(line, "PATCH "):
			versioningPatches++
		}
	}
	// The two unconditional patches are versioning and the archive lifecycle.
	if uploads == 0 || reads == 0 || retentionPatches != 1 || versioningPatches != 2 || bucket["lifecycle"] == nil {
		t.Fatal("handoff did not use create-only uploads, pinned reads, one conditional retention, versioning and lifecycle", uploads, reads, retentionPatches, versioningPatches)
	}
	if locks != 1 || creates != 1 || len(legacy.argv()) != 0 {
		t.Fatal("lock, create or SDK dispatch count", locks, creates, legacy.argv())
	}
}

func TestGoogleStorageSessionPreconditionsAndBindings(t *testing.T) {
	fake := newGCSSessionFake(t)
	client, _ := googleStorageClient(t, fake)
	r := client.googleIdentity
	target := googleIdentityTarget{Account: storageTestAccount, Project: storageTestProject, ProjectNumber: "123456789"}
	ctx := context.Background()
	identity := control.BucketIdentity{Name: storageTestControl, Project: storageTestProject, Location: storageTestRegion}
	bucket, expect, err := storageSessionBucketDocument(identity, "op-0123456789abcdef", controlSoftDeleteSeconds)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := r.storageBucketInsert(ctx, target, bucket, expect)
	if err != nil {
		t.Fatal(err)
	}
	state, exists, err := googleBucketState(raw, storageTestControl, "123456789")
	if err != nil || !exists || state.SoftDeleteSeconds != controlSoftDeleteSeconds || state.Identity.Location != storageTestRegion {
		t.Fatal("control bucket state", state, err)
	}
	if _, exists, _ := googleBucketState(raw, storageTestControl, "987654321"); exists {
		t.Fatal("bucket of another project observed as present")
	}
	// Conditional writes keep the provider's precondition failure.
	if err := r.storageSessionObjectWrite(ctx, target, storageTestControl, "lock/env.json", []byte(`{"a":1}`), 0); err != nil {
		t.Fatal(err)
	}
	if err := r.storageSessionObjectWrite(ctx, target, storageTestControl, "lock/env.json", []byte(`{"a":2}`), 0); err == nil {
		t.Fatal("create-only upload replaced an object")
	}
	if err := r.storageBucketPatch(ctx, target, storageTestControl, nil, []byte(`{}`), 99); err == nil {
		t.Fatal("stale metageneration accepted")
	}
	binding := control.BucketBinding{Bucket: storageTestControl, Role: "roles/storage.objectViewer", Member: "serviceAccount:" + runTestSA,
		ConditionTitle: "ctrldb-prefix", ConditionExpression: `resource.name.startsWith("projects/_/buckets/` + storageTestControl + `/objects/test/")`}
	if err := r.storageBucketChangeBinding(ctx, target, storageTestControl, binding, false); err == nil {
		t.Fatal("removing an absent binding succeeded")
	}
	if err := r.storageBucketChangeBinding(ctx, target, storageTestControl, binding, true); err != nil {
		t.Fatal(err)
	}
	policy, _ := r.storageBucketPolicy(ctx, target, storageTestControl)
	projected, err := gcloudProjection(policy, iamPolicyProjection)
	bindings, perr := parseBucketBindings(projected, storageTestControl)
	if err != nil || perr != nil || len(bindings) != 1 || bindings[0].Member != binding.Member || bindings[0].ConditionTitle != binding.ConditionTitle || fake.policies[storageTestControl]["version"] != float64(3) {
		t.Fatal("binding not added as a version 3 conditional binding", string(projected), err, perr)
	}
	if err := r.storageBucketChangeBinding(ctx, target, storageTestControl, binding, false); err != nil {
		t.Fatal(err)
	}
	if bindings, _ := fake.policies[storageTestControl]["bindings"].([]any); len(bindings) != 0 {
		t.Fatal("binding not removed", bindings)
	}
}
