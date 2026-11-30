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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/control"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// deploymentObjectWrite is the closed target the lock, initial-policy and
// audit-owner renderers produce; the official client accepts nothing else.
type deploymentObjectWrite struct {
	Account            string `json:"account"`
	Project            string `json:"project"`
	Bucket             string `json:"bucket"`
	Object             string `json:"object"`
	ExpectedGeneration uint64 `json:"expectedGeneration"`
	Content            []byte `json:"content"`
	CRC32C             string `json:"crc32c"`
}

const deploymentObjectWriteFields = "bucket,name,generation,metageneration,size,crc32c,timeCreated,contentType"

func parseDeploymentObjectWrite(data []byte) (deploymentObjectWrite, error) {
	var w deploymentObjectWrite
	if !backupAuditExactJSON(data, "account project bucket object expectedGeneration content crc32c") || decodeVersionJSON(data, &w) != nil {
		return deploymentObjectWrite{}, errDeploymentLockInsert
	}
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(w.Content).CRC32C)
	if !accountPattern.MatchString(w.Account) || !runProjectPattern.MatchString(w.Project) || !storageBucketNamePattern.MatchString(w.Bucket) ||
		w.Object == "" || len(w.Object) > 1024 || strings.IndexFunc(w.Object, unicode.IsControl) >= 0 || strings.HasPrefix(w.Object, ".well-known/acme-challenge/") ||
		len(w.Content) == 0 || len(w.Content) > 32768 || w.CRC32C != base64.StdEncoding.EncodeToString(checksum[:]) || w.ExpectedGeneration > 1<<63-1 {
		return deploymentObjectWrite{}, errDeploymentLockInsert
	}
	return w, nil
}

// deploymentObjectWriteFailure is the closed diagnostic recorded when the
// outcome is unknown. Provider error text is never included.
func deploymentObjectWriteFailure(ctx context.Context, err error) []byte {
	return providerWriteFailure(ctx, err, "DeploymentObjectWriteFailureV1")
}

// providerWriteFailure is the closed diagnostic for a mutation whose outcome
// is unknown: category, HTTP status and schema, never provider error text.
func providerWriteFailure(ctx context.Context, err error, schema string) []byte {
	category, status := "unknown", 0
	var apiErr *googleapi.Error
	var netErr net.Error
	switch {
	case errors.As(err, &apiErr):
		category = "http"
		if apiErr.Code >= 100 && apiErr.Code <= 599 {
			status = apiErr.Code
		}
	case errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)):
		category = "timeout"
	case errors.As(err, &netErr):
		category = "connection"
	case errors.Is(err, errGoogleDeploymentObjectCredentials):
		category = "credentials"
	}
	raw, _ := json.Marshal(struct {
		Category   string `json:"category"`
		HTTPStatus int    `json:"httpStatus"`
		Outcome    string `json:"outcome"`
		Schema     string `json:"schema"`
	}{category, status, "unknown", schema})
	return raw
}

var errGoogleDeploymentObjectCredentials = errors.New("deployment object write credentials unavailable")

// insertDeploymentObject dispatches the closed conditional upload exactly once
// through the official Cloud Storage client. It returns the API response bytes
// for the fixed field projection, or the closed failure diagnostic with an
// error when the outcome is unknown. It never retries; the caller journals
// intent before and the returned bytes after.
// mutation is the dependency-check kind the legacy transport noted for this
// object (lock, or control for policy seeds and the audit owner).
func (r *googleIdentityReader) insertDeploymentObject(ctx context.Context, data []byte, mutation string) ([]byte, error) {
	w, err := parseDeploymentObjectWrite(data)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return nil, errDeploymentLockInsert
	}
	raw, err := r.insertObjectWrite(ctx, w, mutation)
	switch {
	case err == nil:
		return raw, nil
	case errors.Is(err, errGoogleObjectInsertSetup):
		// Nothing was dispatched and no outcome needs recording.
		return nil, errDeploymentLockInsert
	default:
		return deploymentObjectWriteFailure(ctx, err), errDeploymentLockInsert
	}
}

var errGoogleObjectInsertSetup = errors.New("object insert client unavailable")

// insertObjectWrite sends one conditional upload of an already validated
// write and returns the projected response, or the provider error unchanged
// so a caller can classify a failed precondition.
func (r *googleIdentityReader) insertObjectWrite(ctx context.Context, w deploymentObjectWrite, mutation string) ([]byte, error) {
	target := googleIdentityTarget{Account: w.Account, Project: w.Project}
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, errGoogleDeploymentObjectCredentials
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, target, creds); err != nil {
		return nil, errGoogleDeploymentObjectCredentials
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleDeploymentObjectHTTP{base: r.base, write: w}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{w.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleObjectInsertSetup
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleObjectInsertSetup
	}
	// ChunkSize(0) selects one multipart request; without WithRetry the
	// generated client sends it once, and the transport refuses any redispatch.
	call := api.Objects.Insert(w.Bucket, &storage.Object{Name: w.Object, ContentType: "application/json", Crc32c: w.CRC32C}).
		IfGenerationMatch(int64(w.ExpectedGeneration)).
		Media(bytes.NewReader(w.Content), googleapi.ContentType("application/json"), googleapi.ChunkSize(0)).
		Fields(googleapi.Field(deploymentObjectWriteFields)).Context(ctx)
	noteProviderMutation(mutation)
	_, err = call.Do()
	if raw := transport.response(); err == nil && len(raw) > 0 {
		return raw, nil
	}
	if err == nil {
		err = errDeploymentLockInsert
	}
	return nil, err
}

// googleDeploymentObjectHTTP admits exactly one multipart upload of the closed
// target and records the successful response body.
type googleDeploymentObjectHTTP struct {
	base  http.RoundTripper
	write deploymentObjectWrite
	used  atomic.Bool
	raw   atomic.Pointer[[]byte]
}

func (t *googleDeploymentObjectHTTP) response() []byte {
	if raw := t.raw.Load(); raw != nil {
		return bytes.Clone(*raw)
	}
	return nil
}

func (t *googleDeploymentObjectHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("deployment object upload transport rejected")
	if req == nil || req.URL == nil || req.Method != http.MethodPost || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" ||
		req.URL.EscapedPath() != "/upload/storage/v1/b/"+url.PathEscape(t.write.Bucket)+"/o" || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 5 || q.Get("uploadType") != "multipart" || q.Get("ifGenerationMatch") != strconv.FormatUint(t.write.ExpectedGeneration, 10) ||
		q.Get("fields") != deploymentObjectWriteFields || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || t.used.Swap(true) {
		return nil, invalid
	}
	for _, values := range q {
		if len(values) != 1 {
			return nil, invalid
		}
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, 16<<10+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || len(raw) > 16<<10 {
		return nil, invalid
	}
	if res.StatusCode == http.StatusOK {
		kept := bytes.Clone(raw)
		t.raw.Store(&kept)
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// deploymentObjectTransport performs the three closed deployment object
// uploads. The legacy process boundary and the read client both satisfy it;
// journals and providers depend only on this single-dispatch contract.
type deploymentObjectTransport interface {
	insertDeploymentLock(ctx context.Context, runtime sdkRuntime, target sdkDeploymentLockInsertTarget) ([]byte, error)
	insertDeploymentPolicy(ctx context.Context, runtime sdkRuntime, target sdkDeploymentPolicyInsertTarget, at time.Time) ([]byte, error)
	insertDeploymentAuditOwner(ctx context.Context, runtime sdkRuntime, target sdkDeploymentAuditOwnerInsertTarget, at time.Time) ([]byte, error)
}

var _ deploymentObjectTransport = (*processBoundary)(nil)
var _ deploymentObjectTransport = (*ReadClient)(nil)

// With explicit ADC (the CLI) uploads use the official client; the runtime is
// then unused. Without it they use the legacy SDK program.
func (c *ReadClient) insertDeploymentLock(ctx context.Context, runtime sdkRuntime, target sdkDeploymentLockInsertTarget) ([]byte, error) {
	if c == nil || c.boundary == nil {
		return nil, errDeploymentLockInsert
	}
	if c.googleIdentity == nil {
		return c.boundary.insertDeploymentLock(ctx, runtime, target)
	}
	if !target.valid() {
		return nil, errDeploymentLockInsert
	}
	data, err := target.requestJSON()
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	return c.googleIdentity.insertDeploymentObject(ctx, data, "lock")
}

func (c *ReadClient) insertDeploymentPolicy(ctx context.Context, runtime sdkRuntime, target sdkDeploymentPolicyInsertTarget, at time.Time) ([]byte, error) {
	if c == nil || c.boundary == nil {
		return nil, errDeploymentPolicyInsert
	}
	if c.googleIdentity == nil {
		return c.boundary.insertDeploymentPolicy(ctx, runtime, target, at)
	}
	data, err := target.requestJSON(at)
	if err != nil {
		return nil, errDeploymentPolicyInsert
	}
	raw, err := c.googleIdentity.insertDeploymentObject(ctx, data, "control")
	if err != nil {
		return raw, errDeploymentPolicyInsert
	}
	return raw, nil
}

func (c *ReadClient) insertDeploymentAuditOwner(ctx context.Context, runtime sdkRuntime, target sdkDeploymentAuditOwnerInsertTarget, at time.Time) ([]byte, error) {
	if c == nil || c.boundary == nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	if c.googleIdentity == nil {
		return c.boundary.insertDeploymentAuditOwner(ctx, runtime, target, at)
	}
	data, err := target.requestJSON(at)
	if err != nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	raw, err := c.googleIdentity.insertDeploymentObject(ctx, data, "control")
	if err != nil {
		return raw, errDeploymentAuditOwnerInsert
	}
	return raw, nil
}

// transportBoundary is the process boundary a write was bound to, so the
// readback can require the same client (legacy boundary or read client).
func transportBoundary(transport deploymentObjectTransport) *processBoundary {
	switch t := transport.(type) {
	case *processBoundary:
		return t
	case *ReadClient:
		if t != nil {
			return t.boundary
		}
	}
	return nil
}
