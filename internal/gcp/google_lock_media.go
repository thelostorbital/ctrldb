// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"cloud.google.com/go/storage"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const googleLockMediaLimit = 32768

type googleLockMediaTarget struct {
	Identity       googleIdentityTarget
	Bucket, Object string
	Generation     int64
}

// Pinned media reads cover the control objects this client creates: the
// environment lock and the two approved initial policy seeds.
func controlMediaObject(object string) bool {
	env := strings.TrimSuffix(strings.TrimPrefix(object, "locks/"), ".json")
	if name, err := control.LockObjectName(env); err == nil && name.String() == object {
		return true
	}
	rest, ok := strings.CutPrefix(object, "policy/")
	env, _, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 {
		return false
	}
	approved, err1 := control.ApprovedPolicyObjectName(env)
	ceiling, err2 := control.CostCeilingObjectName(env)
	return (err1 == nil && approved.String() == object) || (err2 == nil && ceiling.String() == object)
}

// auditOwnerMediaObject accepts exactly the deployment audit owner name,
// operations/<env>/<operation>/deployment/owner.json; the environment and
// operation ID are validated by the control package's operation naming.
func auditOwnerMediaObject(object string) bool {
	parts := strings.Split(object, "/")
	if len(parts) != 5 || parts[0] != "operations" || parts[3] != "deployment" || parts[4] != "owner.json" {
		return false
	}
	_, err := control.BootstrapOwnerObjectName(parts[1], parts[2], 1)
	return err == nil
}

func (t googleLockMediaTarget) valid() bool {
	return (controlMediaObject(t.Object) || auditOwnerMediaObject(t.Object)) && storageBucketNamePattern.MatchString(t.Bucket) && t.Generation > 0 &&
		accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber)
}

// Preserve the existing process/session binding and short read reuse while
// selecting the transport before dispatch. Native failures never use the SDK.
func (c *ReadClient) readDeploymentLockMedia(ctx context.Context, runtime sdkRuntime, target googleLockMediaTarget) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || !runtime.matches(c.boundary) {
		return nil, errDeploymentLockInsert
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return nil, errDeploymentLockInsert
	}
	if c.googleIdentity == nil {
		common := commandContext{account: target.Identity.Account, project: target.Identity.Project}
		pinned := objectURL(target.Bucket, target.Object) + "#" + strconv.FormatInt(target.Generation, 10)
		return c.run(ctx, "DeploymentLockPinnedReadV1", globalArguments(common, "storage", "cat", pinned))
	}
	if c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errDeploymentLockInsert
	}
	result, err := c.reusedReadFor(ctx, "google-lock-media", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		data, err := c.googleIdentity.lockMedia(bounded, target)
		return runner.Result{Stdout: data}, err
	})
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	return bytes.Clone(result.Stdout), nil
}

// Only returns transport bytes. The caller must still verify the current
// metadata on both sides, descriptor checksum/size, expected bytes and schema.
func (r *googleIdentityReader) lockMedia(ctx context.Context, target googleLockMediaTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !target.valid() {
		return nil, errDeploymentLockInsert
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, errDeploymentLockInsert
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	selected := auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider})
	transport := &googleLockMediaHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: selected, Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	client, err := storage.NewClient(ctx, storage.WithJSONReads(), storage.WithDisabledClientMetrics(), option.WithAuthCredentials(selected), option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	defer func() { _ = client.Close() }()
	reader, err := client.Bucket(target.Bucket).Object(target.Object).Generation(target.Generation).Retryer(storage.WithPolicy(storage.RetryNever)).NewRangeReader(ctx, 0, googleLockMediaLimit)
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	data, err := io.ReadAll(io.LimitReader(reader, googleLockMediaLimit+1))
	closeErr := reader.Close()
	if err != nil || closeErr != nil || ctx.Err() != nil || len(data) == 0 || len(data) > googleLockMediaLimit {
		return nil, errDeploymentLockInsert
	}
	return data, nil
}

// RetryNever does not disable Cloud Storage's body-stream reopening. Fully
// buffer and close the bounded response before exposing it to that reader.
// The one-dispatch guard also rejects auth refresh or future client retries.
type googleLockMediaHTTP struct {
	base   http.RoundTripper
	target googleLockMediaTarget
	used   atomic.Bool
}

func (t *googleLockMediaHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	fail := errDeploymentLockInsert
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b/"+t.target.Bucket+"/o/"+url.PathEscape(t.target.Object) || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("Range") != "bytes=0-32767" || req.Header.Get("If-None-Match") != "" || req.Header.Get("Accept-Encoding") != "" {
		return nil, fail
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 4 || len(q["alt"]) != 1 || q.Get("alt") != "media" || len(q["generation"]) != 1 || q.Get("generation") != strconv.FormatInt(t.target.Generation, 10) || len(q["projection"]) != 1 || q.Get("projection") != "full" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" || t.used.Swap(true) {
		return nil, fail
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, fail
	}
	wire, err := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if err != nil || closeErr != nil || int64(len(wire)) > readStdoutLimit || req.Context().Err() != nil || (res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent) {
		return nil, fail
	}
	if (res.ContentLength >= 0 && res.ContentLength != int64(len(wire))) || len(res.Header.Values("Content-Encoding")) > 1 || len(res.Header.Values("X-Goog-Generation")) > 1 {
		return nil, fail
	}
	if generation := res.Header.Get("X-Goog-Generation"); generation != "" && generation != strconv.FormatInt(t.target.Generation, 10) {
		return nil, fail
	}
	data, err := googleLockMediaDecode(wire, res.Header.Get("Content-Encoding"))
	if err != nil || req.Context().Err() != nil {
		return nil, fail
	}
	if res.Header.Get("Content-Encoding") == "gzip" || res.Header.Get("Content-Encoding") == "deflate" {
		res.Header.Del("Content-Encoding")
		res.Header.Set("Content-Length", strconv.Itoa(len(data)))
		res.ContentLength = int64(len(data))
		res.Uncompressed = true
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	return res, nil
}

// Match httplib2's gzip and zlib/raw-deflate decoding, while bounding expanded
// bytes before allocation. Errors never expose a partial lock or provider text.
func googleLockMediaDecode(wire []byte, encoding string) ([]byte, error) {
	malformed := false
	decode := func(reader io.ReadCloser, err error) ([]byte, error) {
		if err != nil {
			malformed = true
			return nil, errDeploymentLockInsert
		}
		data, err := io.ReadAll(io.LimitReader(reader, googleLockMediaLimit+1))
		closeErr := reader.Close()
		malformed = err != nil || closeErr != nil
		if err != nil || closeErr != nil || len(data) == 0 || len(data) > googleLockMediaLimit {
			return nil, errDeploymentLockInsert
		}
		return data, nil
	}
	switch encoding {
	case "gzip":
		return decode(gzip.NewReader(bytes.NewReader(wire)))
	case "deflate":
		data, err := decode(zlib.NewReader(bytes.NewReader(wire)))
		if err == nil || !malformed {
			return data, err
		}
		return decode(flate.NewReader(bytes.NewReader(wire)), nil)
	default:
		if len(wire) == 0 || len(wire) > googleLockMediaLimit {
			return nil, errDeploymentLockInsert
		}
		return bytes.Clone(wire), nil
	}
}
