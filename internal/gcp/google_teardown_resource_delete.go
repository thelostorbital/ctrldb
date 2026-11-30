// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	cloudresourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	iam "google.golang.org/api/iam/v1"
	monitoring "google.golang.org/api/monitoring/v3"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
	storage "google.golang.org/api/storage/v1"
	storagetransfer "google.golang.org/api/storagetransfer/v1"
)

// googleTeardownResourceRequest is the one HTTP request the official client
// must send for a recorded non-Compute teardown target: the same identity and
// provider precondition the pinned SDK program sent.
type googleTeardownResourceRequest struct {
	host, method, path, query string
	// project is the project segment of a project-scoped name; the fresh
	// identity observation must bind it before dispatch.
	project string
	// body is the exact JSON request body, compared semantically; nil for none.
	body []byte
	// noContent admits the storage API's empty 204 success.
	noContent bool
}

var googleTeardownResourceEndpoints = map[string]string{
	"secret": "https://secretmanager.googleapis.com/", "service-account": "https://iam.googleapis.com/", "iam-role": "https://iam.googleapis.com/",
	"bucket": "https://storage.googleapis.com/storage/v1/", "object": "https://storage.googleapis.com/storage/v1/",
	"alert-channel": "https://monitoring.googleapis.com/", "alert-policy": "https://monitoring.googleapis.com/", "metric-descriptor": "https://monitoring.googleapis.com/",
	"transfer-job": "https://storagetransfer.googleapis.com/", "project-binding": "https://cloudresourcemanager.googleapis.com/",
}

func googleTeardownResourceRequestFor(target teardownTarget) (googleTeardownResourceRequest, bool) {
	if !target.validDelete() {
		return googleTeardownResourceRequest{}, false
	}
	fail := func() (googleTeardownResourceRequest, bool) { return googleTeardownResourceRequest{}, false }
	query := func(extra ...string) string {
		values := url.Values{"alt": {"json"}, "prettyPrint": {"false"}}
		for i := 0; i+1 < len(extra); i += 2 {
			values.Set(extra[i], extra[i+1])
		}
		return values.Encode()
	}
	// Reuse the reviewed read validators for each recorded name shape.
	read := target
	read.Etag, read.Generation, read.Metageneration, read.Bucket, read.Body = "", "", "", "", nil
	request := googleTeardownResourceRequest{method: http.MethodDelete}
	switch target.Kind {
	case "secret":
		if !validGoogleTeardownSecretTarget(read) {
			return fail()
		}
		request.host, request.path, request.query = "secretmanager.googleapis.com", "/v1/"+target.Name, query("etag", target.Etag)
		request.project = strings.Split(target.Name, "/")[1]
	case "service-account":
		request.host, request.path, request.query = "iam.googleapis.com", "/v1/projects/-/serviceAccounts/"+target.Name, query()
	case "iam-role":
		etag, err := base64.URLEncoding.Strict().DecodeString(target.Etag)
		if err != nil || len(etag) == 0 || !validGoogleTeardownRoleTarget(read) {
			return fail()
		}
		request.host, request.path, request.query = "iam.googleapis.com", "/v1/"+target.Name, query("etag", target.Etag)
	case "bucket":
		if !storageBucketNamePattern.MatchString(target.Name) {
			return fail()
		}
		request.host, request.path, request.query = "storage.googleapis.com", "/storage/v1/b/"+target.Name, query("ifMetagenerationMatch", target.Metageneration)
		request.noContent = true
	case "object":
		if !storageBucketNamePattern.MatchString(target.Bucket) || !validTeardownObjectName(target.Name) {
			return fail()
		}
		request.host, request.path, request.query = "storage.googleapis.com", "/storage/v1/b/"+target.Bucket+"/o/"+target.Name, query("generation", target.Generation, "ifGenerationMatch", target.Generation)
		request.noContent = true
	case "alert-channel", "alert-policy", "metric-descriptor":
		valid := map[string]func(teardownTarget) bool{"alert-channel": validGoogleTeardownAlertChannelTarget, "alert-policy": validGoogleTeardownAlertPolicyTarget, "metric-descriptor": validGoogleTeardownMetricDescriptorTarget}[target.Kind]
		if !valid(read) {
			return fail()
		}
		request.host, request.path, request.query = "monitoring.googleapis.com", "/v3/"+target.Name, query()
		request.project = strings.Split(target.Name, "/")[1]
	case "transfer-job":
		if !validGoogleTeardownTransferJobTarget(read) {
			return fail()
		}
		body, err := json.Marshal(map[string]any{"projectId": target.Project, "transferJob": map[string]string{"status": "DELETED"}, "updateTransferJobFieldMask": "status"})
		if err != nil {
			return fail()
		}
		request.host, request.method, request.path, request.query, request.body = "storagetransfer.googleapis.com", http.MethodPatch, "/v1/"+target.Name, query(), body
	case "project-binding":
		body, err := json.Marshal(map[string]any{"policy": target.Body, "updateMask": "bindings,etag"})
		if err != nil {
			return fail()
		}
		request.host, request.method, request.path, request.query, request.body = "cloudresourcemanager.googleapis.com", http.MethodPost, "/v1/projects/"+target.Project+":setIamPolicy", query(), body
	default:
		return fail()
	}
	return request, true
}

// validTeardownObjectName admits a storage object name the API accepts: valid
// UTF-8 of 1 to 1024 bytes without control characters or the reserved
// relative names. The common target check already refuses whitespace.
func validTeardownObjectName(name string) bool {
	if name == "" || len(name) > 1024 || name == "." || name == ".." || strings.HasPrefix(name, ".well-known/acme-challenge/") {
		return false
	}
	if !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7F {
			return false
		}
	}
	return true
}

// sameTeardownRequestJSON compares two JSON documents by value with exact
// numbers, so field order and spacing may differ but no field or value may.
func sameTeardownRequestJSON(a, b []byte) bool {
	decode := func(raw []byte) (any, bool) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value any
		if decoder.Decode(&value) != nil || decoder.More() {
			return nil, false
		}
		return value, true
	}
	left, ok := decode(a)
	if !ok {
		return false
	}
	right, ok := decode(b)
	return ok && reflect.DeepEqual(left, right)
}

func (c *ReadClient) deleteTeardownGoogleResource(ctx context.Context, runtime sdkRuntime, target teardownTarget) ([]byte, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || sdkCallTimeout <= 0 || sdkCallTimeout > defaultSDKCallTimeout {
		return nil, errTeardown
	}
	if _, ok := googleTeardownResourceRequestFor(target); !ok {
		return nil, errTeardown
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: sdkCallTimeout, StdoutLimitBytes: teardownDeleteResponseLimit, StderrLimitBytes: 1024}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return nil, errTeardown
	}
	// Match the legacy all-resource cache invalidation before dispatch, even
	// when credentials, cancellation or the provider later make the outcome unknown.
	noteProviderMutation("all")
	bounded, cancel := context.WithTimeout(ctx, sdkCallTimeout)
	defer cancel()
	return c.googleIdentity.deleteTeardownResource(bounded, target)
}

func (r *googleIdentityReader) deleteTeardownResource(ctx context.Context, target teardownTarget) ([]byte, error) {
	expected, ok := googleTeardownResourceRequestFor(target)
	if ctx == nil || ctx.Err() != nil || !ok {
		return nil, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errTeardown
	}
	defer r.closeIdle()
	observed, err := r.readWithCredentials(ctx, identity, creds)
	if err != nil || (expected.project != "" && expected.project != observed.Project && expected.project != observed.ProjectNumber) {
		return nil, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownResourceDeleteHTTP{base: r.base, target: target, expected: expected}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	options := []option.ClientOption{option.WithHTTPClient(hc), option.WithEndpoint(googleTeardownResourceEndpoints[target.Kind]), option.WithLogger(logger)}
	// The transport keeps the authoritative response; typed decoding is advisory.
	_ = googleTeardownResourceDispatch(ctx, options, target)
	if ctx.Err() != nil || !transport.observed {
		return bytes.Clone(transport.raw), errTeardown
	}
	return bytes.Clone(transport.raw), nil
}

// googleTeardownResourceDispatch issues the one official-client call for the
// target's kind. These generated clients do not retry, and the transport
// refuses any second request.
func googleTeardownResourceDispatch(ctx context.Context, options []option.ClientOption, target teardownTarget) error {
	switch target.Kind {
	case "secret":
		api, err := secretmanager.NewService(ctx, options...)
		if err != nil {
			return err
		}
		_, err = api.Projects.Secrets.Delete(target.Name).Etag(target.Etag).Context(ctx).Do()
		return err
	case "service-account", "iam-role":
		api, err := iam.NewService(ctx, options...)
		if err != nil {
			return err
		}
		if target.Kind == "service-account" {
			_, err = api.Projects.ServiceAccounts.Delete("projects/-/serviceAccounts/" + target.Name).Context(ctx).Do()
			return err
		}
		_, err = api.Projects.Roles.Delete(target.Name).Etag(target.Etag).Context(ctx).Do()
		return err
	case "bucket", "object":
		api, err := storage.NewService(ctx, options...)
		if err != nil {
			return err
		}
		if target.Kind == "bucket" {
			metageneration, err := strconv.ParseInt(target.Metageneration, 10, 64)
			if err != nil {
				return errTeardown
			}
			return api.Buckets.Delete(target.Name).IfMetagenerationMatch(metageneration).Context(ctx).Do()
		}
		generation, err := strconv.ParseInt(target.Generation, 10, 64)
		if err != nil {
			return errTeardown
		}
		return api.Objects.Delete(target.Bucket, target.Name).Generation(generation).IfGenerationMatch(generation).Context(ctx).Do()
	case "alert-channel", "alert-policy", "metric-descriptor":
		api, err := monitoring.NewService(ctx, options...)
		if err != nil {
			return err
		}
		switch target.Kind {
		case "alert-channel":
			// force is omitted: a channel still referenced by a policy is refused.
			_, err = api.Projects.NotificationChannels.Delete(target.Name).Context(ctx).Do()
		case "alert-policy":
			_, err = api.Projects.AlertPolicies.Delete(target.Name).Context(ctx).Do()
		default:
			_, err = api.Projects.MetricDescriptors.Delete(target.Name).Context(ctx).Do()
		}
		return err
	case "transfer-job":
		api, err := storagetransfer.NewService(ctx, options...)
		if err != nil {
			return err
		}
		// Transfer jobs are never hard-deleted; DELETED is terminal and stops schedules.
		_, err = api.TransferJobs.Patch(target.Name, &storagetransfer.UpdateTransferJobRequest{ProjectId: target.Project, TransferJob: &storagetransfer.TransferJob{Status: "DELETED"}, UpdateTransferJobFieldMask: "status"}).Context(ctx).Do()
		return err
	case "project-binding":
		var policy cloudresourcemanager.Policy
		if json.Unmarshal(target.Body, &policy) != nil {
			return errTeardown
		}
		api, err := cloudresourcemanager.NewService(ctx, options...)
		if err != nil {
			return err
		}
		// The complete reviewed policy carries the observed etag, so a
		// concurrent change fails instead of being overwritten.
		_, err = api.Projects.SetIamPolicy(target.Project, &cloudresourcemanager.SetIamPolicyRequest{Policy: &policy, UpdateMask: "bindings,etag"}).Context(ctx).Do()
		return err
	}
	return errTeardown
}

// This transport issues exactly one mutation and captures a complete
// successful response before checking cancellation, so the caller can journal
// uncertain results.
type googleTeardownResourceDeleteHTTP struct {
	base     http.RoundTripper
	target   teardownTarget
	expected googleTeardownResourceRequest
	used     atomic.Bool
	observed bool
	raw      []byte
}

func (t *googleTeardownResourceDeleteHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	expected, ok := googleTeardownResourceRequestFor(t.target)
	if !ok || !sameGoogleTeardownResourceRequest(expected, t.expected) || req == nil || req.URL == nil || req.Method != expected.method || req.URL.Scheme != "https" || req.URL.Host != expected.host || req.URL.User != nil || req.URL.Fragment != "" || !googleTeardownResourcePath(req.URL, expected, t.target) || req.URL.RawQuery != expected.query || (req.Host != "" && req.Host != req.URL.Host) || req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	if expected.body == nil {
		if req.Body != nil && req.Body != http.NoBody {
			return nil, errTeardown
		}
	} else {
		if req.Body == nil || req.Body == http.NoBody {
			return nil, errTeardown
		}
		sent, err := io.ReadAll(io.LimitReader(req.Body, teardownDeleteResponseLimit+1))
		_ = req.Body.Close()
		// The typed request must carry exactly the reviewed fields and values.
		if err != nil || len(sent) > teardownDeleteResponseLimit || !sameTeardownRequestJSON(sent, expected.body) {
			return nil, errTeardown
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(sent))
		req.ContentLength = int64(len(sent))
		req.GetBody = nil
	}
	res, dispatchErr := t.base.RoundTrip(req)
	if res == nil || res.Body == nil {
		return nil, errTeardown
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, teardownDeleteResponseLimit+1))
	closeErr := res.Body.Close()
	if readErr == nil && len(raw) <= teardownDeleteResponseLimit {
		switch {
		case res.StatusCode == http.StatusNoContent && expected.noContent && len(bytes.TrimSpace(raw)) == 0:
			// The SDK program printed "{}" for an empty success.
			t.raw = []byte("{}\n")
		case res.StatusCode == http.StatusOK && !expected.noContent:
			if normalized, err := teardownDeleteSDKJSON(raw); err == nil && len(normalized) > 1 && normalized[0] == '{' {
				t.raw = normalized
			}
		}
	}
	if dispatchErr != nil || readErr != nil || closeErr != nil || req.Context().Err() != nil || len(t.raw) == 0 {
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

func sameGoogleTeardownResourceRequest(a, b googleTeardownResourceRequest) bool {
	return a.host == b.host && a.method == b.method && a.path == b.path && a.query == b.query && a.project == b.project && a.noContent == b.noContent && bytes.Equal(a.body, b.body)
}

// An object name is one escaped path segment; every other kind's path is fixed
// by its validated name and must arrive without escaping changes.
func googleTeardownResourcePath(u *url.URL, expected googleTeardownResourceRequest, target teardownTarget) bool {
	if target.Kind != "object" {
		return u.EscapedPath() == expected.path && u.Path == expected.path
	}
	prefix := "/storage/v1/b/" + target.Bucket + "/o/"
	escaped, ok := strings.CutPrefix(u.EscapedPath(), prefix)
	return ok && u.Path == expected.path && escaped != "" && !strings.Contains(escaped, "/")
}
