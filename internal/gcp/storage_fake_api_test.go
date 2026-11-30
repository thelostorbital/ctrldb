// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// storageFakeAPI answers the storage session's Cloud Storage requests from a
// gcloud-command storage fake. Each request runs the command the retired
// CLI transport sent for the same operation, and the command's JSON output
// becomes the API response. The fake's state, failure injection, wrapping
// runners and argv assertions therefore keep their meaning.
type storageFakeAPI struct {
	t        *testing.T
	mu       sync.Mutex
	run      runner.Runner
	policies map[string]map[string]any // last policy read per bucket
}

// storageFakeAPIs finds the adapter of a client so a test can swap the
// command fake (formerly client.boundary) for a fault-injecting wrapper.
var storageFakeAPIs sync.Map

// attachStorageFake selects the ADC boundary for a storage client and serves
// its Cloud Storage requests from run.
func attachStorageFake(t *testing.T, client *StorageClient, run runner.Runner) *storageFakeAPI {
	t.Helper()
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", storageTestAccount), identityProjectFixture, 200)
	api := &storageFakeAPI{t: t, run: run, policies: map[string]map[string]any{}}
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "storage.googleapis.com" {
			return api.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	client.googleIdentity = r
	storageFakeAPIs.Store(client, api)
	t.Cleanup(func() { storageFakeAPIs.Delete(client) })
	return api
}

// setStorageRunner replaces the command fake behind a client's adapter.
func setStorageRunner(t *testing.T, client *StorageClient, run runner.Runner) {
	t.Helper()
	value, ok := storageFakeAPIs.Load(client)
	if !ok {
		t.Fatal("storage client has no fake adapter")
	}
	api := value.(*storageFakeAPI)
	api.mu.Lock()
	api.run = run
	api.mu.Unlock()
}

// storageFakeProjectNumber is the number the identity fixture reports for
// storageTestProject.
const storageFakeProjectNumber = "123456789"

func (a *storageFakeAPI) exec(ctx context.Context, args ...string) (runner.Result, error) {
	a.mu.Lock()
	run := a.run
	a.mu.Unlock()
	args = append(args, "--account="+storageTestAccount, "--project="+storageTestProject, "--quiet", "--verbosity=error")
	return run.Run(ctx, runner.Request{Arguments: args})
}

func storageFakeReply(req *http.Request, status int, body any) (*http.Response, error) {
	var raw []byte
	switch value := body.(type) {
	case []byte:
		raw = value
	case string:
		raw = []byte(value)
	default:
		raw, _ = json.Marshal(value)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(raw)),
		Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
}

// failed converts a failed command into the provider's HTTP failure: the
// precondition and absence classes the CLI printed, anything else a server
// error. A canceled request fails in transport, as the client would see it.
func (a *storageFakeAPI) failed(req *http.Request, result runner.Result, err error) (*http.Response, error) {
	if ctxErr := req.Context().Err(); ctxErr != nil {
		return nil, ctxErr
	}
	message := result.Stderr.String()
	if err != nil {
		message += " " + err.Error()
	}
	code := http.StatusServiceUnavailable
	switch {
	case strings.Contains(message, "412"):
		code = http.StatusPreconditionFailed
	case strings.Contains(message, "404"):
		code = http.StatusNotFound
	case strings.Contains(message, "409"):
		code = http.StatusConflict
	}
	return storageFakeReply(req, code, map[string]any{"error": map[string]any{"code": code, "message": "scripted failure"}})
}

func storageFakeString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}

// storageFakeBucket maps one CLI bucket row onto the API bucket resource.
func storageFakeBucket(row map[string]any) map[string]any {
	bucket := map[string]any{"projectNumber": storageFakeProjectNumber}
	for cli, api := range map[string]string{"name": "name", "location": "location", "default_storage_class": "storageClass",
		"lifecycle_config": "lifecycle", "soft_delete_policy": "softDeletePolicy"} {
		if value, ok := row[cli]; ok {
			bucket[api] = value
		}
	}
	for _, key := range []string{"generation", "metageneration"} {
		if value, ok := row[key]; ok {
			bucket[key] = storageFakeString(value)
		}
	}
	// The JSON API sends the int64 soft-delete duration as a decimal string.
	if policy, ok := row["soft_delete_policy"].(map[string]any); ok {
		converted := map[string]any{}
		for key, value := range policy {
			converted[key] = value
		}
		if value, ok := policy["retentionDurationSeconds"]; ok {
			converted["retentionDurationSeconds"] = storageFakeString(value)
		}
		bucket["softDeletePolicy"] = converted
	}
	if created, ok := row["creation_time"].(string); ok {
		if at, err := time.Parse("2006-01-02T15:04:05-0700", created); err == nil {
			created = at.UTC().Format(time.RFC3339Nano)
		}
		bucket["timeCreated"] = created
	}
	iam := map[string]any{}
	if value, ok := row["uniform_bucket_level_access"]; ok {
		iam["uniformBucketLevelAccess"] = map[string]any{"enabled": value}
	}
	if value, ok := row["public_access_prevention"]; ok {
		iam["publicAccessPrevention"] = value
	}
	if len(iam) > 0 {
		bucket["iamConfiguration"] = iam
	}
	if value, ok := row["versioning_enabled"]; ok {
		bucket["versioning"] = map[string]any{"enabled": value}
	}
	if value, ok := row["retention_period"]; ok {
		policy := map[string]any{"retentionPeriod": storageFakeString(value)}
		if locked, ok := row["retention_policy_is_locked"]; ok {
			policy["isLocked"] = locked
		}
		bucket["retentionPolicy"] = policy
	}
	return bucket
}

func storageFakeObject(row map[string]any) map[string]any {
	object := map[string]any{}
	for cli, api := range map[string]string{"bucket": "bucket", "name": "name", "crc32c_hash": "crc32c", "timeCreated": "timeCreated", "contentType": "contentType"} {
		if value, ok := row[cli]; ok {
			object[api] = value
		}
	}
	for _, key := range []string{"generation", "metageneration", "size"} {
		if value, ok := row[key]; ok {
			object[key] = storageFakeString(value)
		}
	}
	return object
}

func storageFakeRows(stdout []byte) ([]map[string]any, bool) {
	var rows []map[string]any
	decoder := json.NewDecoder(bytes.NewReader(stdout))
	decoder.UseNumber()
	if decoder.Decode(&rows) != nil {
		return nil, false
	}
	return rows, true
}

func (a *storageFakeAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, q := req.Context(), req.URL.Query()
	escaped := req.URL.EscapedPath()
	if bucket, found := strings.CutPrefix(escaped, "/upload/storage/v1/b/"); found && req.Method == http.MethodPost {
		return a.upload(req, strings.TrimSuffix(bucket, "/o"))
	}
	rest, found := strings.CutPrefix(escaped, "/storage/v1/b")
	if !found {
		a.t.Errorf("storage fake: unexpected request %s %s", req.Method, req.URL)
		return nil, errors.New("storage fake: unbound request")
	}
	if rest == "" && req.Method == http.MethodPost {
		return a.insert(req)
	}
	segments := strings.SplitN(strings.TrimPrefix(rest, "/"), "/", 3)
	bucket := segments[0]
	switch {
	case len(segments) == 1 && req.Method == http.MethodGet:
		result, err := a.exec(ctx, "storage", "buckets", "list", "--filter=name="+bucket, "--format=json")
		if err != nil {
			return a.failed(req, result, err)
		}
		rows, ok := storageFakeRows(result.Stdout)
		if !ok {
			return storageFakeReply(req, 200, result.Stdout)
		}
		if len(rows) == 0 {
			return storageFakeReply(req, 404, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}
		return storageFakeReply(req, 200, storageFakeBucket(rows[0]))
	case len(segments) == 1 && req.Method == http.MethodPatch:
		return a.patch(req, bucket)
	case len(segments) == 2 && segments[1] == "lockRetentionPolicy" && req.Method == http.MethodPost:
		result, err := a.exec(ctx, "storage", "buckets", "update", "gs://"+bucket, "--lock-retention-period", "--if-metageneration-match="+q.Get("ifMetagenerationMatch"))
		if err != nil {
			return a.failed(req, result, err)
		}
		return storageFakeReply(req, 200, map[string]any{"name": bucket})
	case len(segments) == 2 && segments[1] == "iam" && req.Method == http.MethodGet:
		result, err := a.exec(ctx, "storage", "buckets", "get-iam-policy", "gs://"+bucket, "--format=json")
		if err != nil {
			return a.failed(req, result, err)
		}
		var policy map[string]any
		if json.Unmarshal(result.Stdout, &policy) != nil {
			return storageFakeReply(req, 200, result.Stdout)
		}
		policy["version"] = 3
		a.mu.Lock()
		a.policies[bucket] = policy
		a.mu.Unlock()
		return storageFakeReply(req, 200, policy)
	case len(segments) == 2 && segments[1] == "iam" && req.Method == http.MethodPut:
		return a.setPolicy(req, bucket)
	case len(segments) == 2 && segments[1] == "o" && req.Method == http.MethodGet:
		result, err := a.exec(ctx, "storage", "objects", "list", "gs://"+bucket, "--filter=name~^"+q.Get("prefix"), "--format=json")
		if err != nil {
			return a.failed(req, result, err)
		}
		rows, ok := storageFakeRows(result.Stdout)
		if !ok {
			return storageFakeReply(req, 200, result.Stdout)
		}
		page := map[string]any{}
		if len(rows) > 0 {
			items := make([]any, len(rows))
			for index, row := range rows {
				items[index] = map[string]any{"name": row["name"]}
			}
			page["items"] = items
		}
		return storageFakeReply(req, 200, page)
	case len(segments) == 3 && segments[1] == "o" && req.Method == http.MethodGet:
		object, err := url.PathUnescape(segments[2])
		if err != nil {
			return nil, err
		}
		if q.Get("alt") == "media" {
			result, err := a.exec(ctx, "storage", "cat", "gs://"+bucket+"/"+object+"#"+q.Get("generation"))
			if err != nil {
				return a.failed(req, result, err)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}, "X-Goog-Generation": {q.Get("generation")}},
				ContentLength: int64(len(result.Stdout)), Body: io.NopCloser(bytes.NewReader(result.Stdout)), Request: req}, nil
		}
		result, err := a.exec(ctx, "storage", "objects", "list", "gs://"+bucket+"/"+object, "--format=json")
		if err != nil {
			return a.failed(req, result, err)
		}
		rows, ok := storageFakeRows(result.Stdout)
		if !ok {
			return storageFakeReply(req, 200, result.Stdout)
		}
		if len(rows) == 0 {
			return storageFakeReply(req, 404, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}
		return storageFakeReply(req, 200, storageFakeObject(rows[0]))
	}
	a.t.Errorf("storage fake: unexpected request %s %s", req.Method, req.URL)
	return nil, errors.New("storage fake: unbound request")
}

func (a *storageFakeAPI) insert(req *http.Request) (*http.Response, error) {
	var body struct {
		Name             string            `json:"name"`
		Location         string            `json:"location"`
		StorageClass     string            `json:"storageClass"`
		Labels           map[string]string `json:"labels"`
		SoftDeletePolicy *struct {
			RetentionDurationSeconds string `json:"retentionDurationSeconds"`
		} `json:"softDeletePolicy"`
	}
	raw, _ := io.ReadAll(req.Body)
	if json.Unmarshal(raw, &body) != nil || body.Name == "" {
		a.t.Errorf("storage fake: bucket insert body %s", raw)
		return nil, errors.New("storage fake: malformed insert")
	}
	args := []string{"storage", "buckets", "create", "gs://" + body.Name, "--location=" + body.Location,
		"--uniform-bucket-level-access", "--public-access-prevention", "--default-storage-class=" + body.StorageClass}
	if body.SoftDeletePolicy != nil {
		args = append(args, "--soft-delete-duration="+body.SoftDeletePolicy.RetentionDurationSeconds+"s")
	}
	args = append(args, "--labels=ctrldb-operation="+body.Labels["ctrldb-operation"])
	result, err := a.exec(req.Context(), args...)
	if err != nil {
		return a.failed(req, result, err)
	}
	rows, ok := storageFakeRows(result.Stdout)
	if !ok || len(rows) != 1 {
		// A response that is no bucket reaches the client unchanged.
		return storageFakeReply(req, 200, result.Stdout)
	}
	return storageFakeReply(req, 200, storageFakeBucket(rows[0]))
}

func (a *storageFakeAPI) patch(req *http.Request, bucket string) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || len(body) != 1 {
		a.t.Errorf("storage fake: bucket patch body %s", raw)
		return nil, errors.New("storage fake: malformed patch")
	}
	args := []string{"storage", "buckets", "update", "gs://" + bucket}
	switch {
	case body["versioning"] != nil:
		args = append(args, "--versioning")
	case body["lifecycle"] != nil:
		path := filepath.Join(a.t.TempDir(), "lifecycle.json")
		if err := os.WriteFile(path, body["lifecycle"], 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--lifecycle-file="+path)
	case body["retentionPolicy"] != nil:
		var policy struct {
			RetentionPeriod string `json:"retentionPeriod"`
		}
		if json.Unmarshal(body["retentionPolicy"], &policy) != nil {
			return nil, errors.New("storage fake: malformed retention")
		}
		args = append(args, "--retention-period="+policy.RetentionPeriod+"s")
	default:
		a.t.Errorf("storage fake: unexpected patch %s", raw)
		return nil, errors.New("storage fake: unexpected patch")
	}
	if expected := req.URL.Query().Get("ifMetagenerationMatch"); expected != "" {
		args = append(args, "--if-metageneration-match="+expected)
	}
	result, err := a.exec(req.Context(), args...)
	if err != nil {
		return a.failed(req, result, err)
	}
	return storageFakeReply(req, 200, map[string]any{"name": bucket})
}

type storageFakeBinding struct{ role, member, expression, title string }

func storageFakeBindings(policy map[string]any) map[storageFakeBinding]bool {
	set := map[storageFakeBinding]bool{}
	bindings, _ := policy["bindings"].([]any)
	for _, value := range bindings {
		entry, _ := value.(map[string]any)
		condition, _ := entry["condition"].(map[string]any)
		role, _ := entry["role"].(string)
		expression, _ := condition["expression"].(string)
		title, _ := condition["title"].(string)
		members, _ := entry["members"].([]any)
		for _, member := range members {
			name, _ := member.(string)
			set[storageFakeBinding{role, name, expression, title}] = true
		}
	}
	return set
}

// setPolicy turns the written policy into the one add or remove binding
// command that changes the policy read just before it.
func (a *storageFakeAPI) setPolicy(req *http.Request, bucket string) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	var written map[string]any
	if json.Unmarshal(raw, &written) != nil {
		return nil, errors.New("storage fake: malformed policy")
	}
	a.mu.Lock()
	read := a.policies[bucket]
	a.mu.Unlock()
	before, after := storageFakeBindings(read), storageFakeBindings(written)
	var changes []string
	var change storageFakeBinding
	verb := ""
	for binding := range after {
		if !before[binding] {
			changes, change, verb = append(changes, "add"), binding, "add-iam-policy-binding"
		}
	}
	for binding := range before {
		if !after[binding] {
			changes, change, verb = append(changes, "remove"), binding, "remove-iam-policy-binding"
		}
	}
	sort.Strings(changes)
	if len(changes) != 1 {
		a.t.Errorf("storage fake: policy write changes %d bindings", len(changes))
		return nil, errors.New("storage fake: policy write is not one binding change")
	}
	result, err := a.exec(req.Context(), "storage", "buckets", verb, "gs://"+bucket, "--member="+change.member, "--role="+change.role,
		"--condition=expression="+change.expression+",title="+change.title)
	if err != nil {
		return a.failed(req, result, err)
	}
	return storageFakeReply(req, 200, written)
}

// upload is `storage cp` of the multipart media to the named object.
func (a *storageFakeAPI) upload(req *http.Request, bucket string) (*http.Response, error) {
	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}
	reader := multipart.NewReader(req.Body, params["boundary"])
	var metadata struct {
		Name string `json:"name"`
	}
	var content []byte
	for index := 0; ; index++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		if index == 0 {
			if json.Unmarshal(raw, &metadata) != nil {
				return nil, errors.New("storage fake: malformed upload metadata")
			}
		} else {
			content = raw
		}
	}
	path := filepath.Join(a.t.TempDir(), "upload")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return nil, err
	}
	result, err := a.exec(req.Context(), "storage", "cp", path, "gs://"+bucket+"/"+metadata.Name,
		"--if-generation-match="+req.URL.Query().Get("ifGenerationMatch"), "--content-type=application/json")
	if err != nil {
		return a.failed(req, result, err)
	}
	return storageFakeReply(req, 200, map[string]any{"bucket": bucket, "name": metadata.Name})
}
