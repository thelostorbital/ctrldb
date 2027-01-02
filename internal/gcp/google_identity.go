// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	resourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	oauth "google.golang.org/api/oauth2/v2"
	"google.golang.org/api/option"
)

const googleIdentityLimit = 64 << 10

// This boundary reads only the explicitly selected human and project. It does
// not discover ambient credentials, impersonate, grant access, or fall back to
// the SDK. Refreshable credentials for the unchanged, explicitly selected ADC
// file are retained, and a verified identity serves the same target and
// credential object for up to identityReuseWindow (owner decision D7).
type googleIdentityReader struct {
	filename  string
	base      http.RoundTripper
	closeIdle func()
	mu        sync.Mutex
	digest    [sha256.Size]byte
	creds     *auth.Credentials
	// verified holds the newest verified identity per target, bound to the
	// credential object it was read with.
	verifiedMu sync.Mutex
	verified   map[googleIdentityTarget]googleVerifiedIdentity
	// metadata, when set, replaces the ADC file with the workload's attached
	// service account (see google_identity_metadata.go).
	metadata *googleMetadataIdentity
}

type googleIdentityTarget struct {
	Account, Project, ProjectNumber string
}

// identityReuseWindow bounds how long the reader serves an identity it
// verified for the same target and credential object (owner decision D7,
// 3 Dec 2026: per-read identity checks were about two thirds of live calls).
// Identity, IAM and transfer mutations of this process invalidate it at once.
const identityReuseWindow = 30 * time.Second

// identityReuseDisabled makes every identity read observe the provider; gcp
// test fixtures of the identity brackets set it, production never does.
var identityReuseDisabled atomic.Bool

type googleVerifiedIdentity struct {
	creds     *auth.Credentials
	identity  googleProjectIdentity
	at        time.Time
	mutations uint64
}

// reusable returns an identity verified for this exact target and credential
// object within identityReuseWindow, before any identity, IAM or transfer
// mutation of this process.
func (r *googleIdentityReader) reusable(target googleIdentityTarget, creds *auth.Credentials) (googleProjectIdentity, bool) {
	if identityReuseDisabled.Load() {
		return googleProjectIdentity{}, false
	}
	r.verifiedMu.Lock()
	defer r.verifiedMu.Unlock()
	v, ok := r.verified[target]
	age := time.Since(v.at)
	if !ok || v.creds != creds || age < 0 || age >= identityReuseWindow || v.mutations != mutationVersion(identityKinds) {
		return googleProjectIdentity{}, false
	}
	return v.identity, true
}

func (r *googleIdentityReader) remember(target googleIdentityTarget, creds *auth.Credentials, identity googleProjectIdentity, at time.Time, mutations uint64) {
	r.verifiedMu.Lock()
	defer r.verifiedMu.Unlock()
	if r.verified == nil {
		r.verified = map[googleIdentityTarget]googleVerifiedIdentity{}
	}
	r.verified[target] = googleVerifiedIdentity{creds, identity, at, mutations}
}

type googleProjectIdentity struct {
	Account, Project, ProjectNumber string
}

func newGoogleIdentityReader(filename string) *googleIdentityReader {
	transport := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 2,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: googleIdentityLimit,
	}
	// Every official client built on this reader sends through the trace
	// transport, which records nothing unless the operator enabled the trace,
	// and resends only transiently failed reads, each attempt traced.
	return &googleIdentityReader{filename: filename, base: providerReadRetry{base: providerTraceHTTP{base: transport}}, closeIdle: transport.CloseIdleConnections}
}

func googleIdentityFailure(kind ReadFailureKind) error {
	return &ReadError{kind: kind, source: "GoogleProjectIdentityV1"}
}

// googleIdentityCallFailure classifies a failed identity API call. A provider
// answer (an HTTP error status or a rejected credential) is an identity
// failure; cancellation, timeouts and transport failures stay process
// failures so that they are not reported as a foreign identity.
func googleIdentityCallFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return googleIdentityFailure(ReadFailureProcess)
	}
	var apiErr *googleapi.Error
	var authErr *auth.Error
	if errors.As(err, &apiErr) || errors.As(err, &authErr) {
		return googleIdentityFailure(ReadFailureIdentity)
	}
	return googleIdentityFailure(ReadFailureProcess)
}

// Userinfo is an OAuth API, not a quota-consuming Cloud API. It shares the
// selected token provider but must not receive the Cloud quota-project header.
func (r *googleIdentityReader) Read(ctx context.Context, target googleIdentityTarget) (googleProjectIdentity, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return googleProjectIdentity{}, err
	}
	defer r.closeIdle()
	return r.readWithCredentials(ctx, target, creds)
}

// identityCredentials and readWithCredentials let another read-only API use
// exactly the credential object whose principal and project were verified.
// Reloading ADC between verification and dispatch could select another user.
func (r *googleIdentityReader) identityCredentials(ctx context.Context, target googleIdentityTarget) (*auth.Credentials, error) {
	if r == nil || r.base == nil || r.closeIdle == nil || !validGoogleRequestContext(ctx) {
		return nil, googleIdentityFailure(ReadFailureInvalid)
	}
	if !iamHumanAccountPattern.MatchString(target.Account) || !runProjectPattern.MatchString(target.Project) ||
		(target.ProjectNumber != "" && !iamUniqueIDPattern.MatchString(target.ProjectNumber)) {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	if ctx.Err() != nil {
		return nil, googleIdentityFailure(ReadFailureProcess)
	}
	creds, err := r.credentials(target)
	if err != nil {
		// Only this file's own fixed texts are kept; any other error is not.
		var failure *ReadError
		if errors.As(err, &failure) && failure.kind == ReadFailureIdentity {
			return nil, failure
		}
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	if ctx.Err() != nil {
		return nil, googleIdentityFailure(ReadFailureProcess)
	}
	return creds, nil
}

func (r *googleIdentityReader) readWithCredentials(ctx context.Context, target googleIdentityTarget, creds *auth.Credentials) (googleProjectIdentity, error) {
	fail := func(kind ReadFailureKind) (googleProjectIdentity, error) {
		return googleProjectIdentity{}, googleIdentityFailure(kind)
	}
	if !validGoogleRequestContext(ctx) {
		return fail(ReadFailureInvalid)
	}
	if r.metadata != nil {
		return r.metadata.identity(ctx, target)
	}
	if identity, ok := r.reusable(target, creds); ok {
		return identity, nil
	}
	started, mutations := time.Now(), mutationVersion(identityKinds)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	makeClient := func(kind string) (*http.Client, error) {
		headers := http.Header{}
		if kind == "project" {
			headers.Set("X-Goog-User-Project", target.Project)
		}
		client, err := httptransport.NewClient(&httptransport.Options{
			Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
			Headers:     headers, DisableTelemetry: true,
			UniverseDomain: "googleapis.com", Logger: logger,
			BaseRoundTripper: googleIdentityHTTP{base: r.base, kind: kind, project: target.Project},
		})
		if err != nil {
			return nil, googleIdentityFailure(ReadFailureIdentity)
		}
		client.Timeout = 30 * time.Second
		client.CheckRedirect = noGoogleIdentityRedirect
		return client, nil
	}
	identityHTTP, err := makeClient("identity")
	if err != nil {
		return fail(ReadFailureIdentity)
	}
	identity, err := oauth.NewService(ctx, option.WithHTTPClient(identityHTTP), option.WithEndpoint("https://www.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return fail(ReadFailureIdentity)
	}
	who, err := identity.Userinfo.Get().Fields("email,verified_email").Context(ctx).Do()
	if err != nil || ctx.Err() != nil {
		return googleProjectIdentity{}, googleIdentityCallFailure(ctx, err)
	}
	if who == nil || who.Email != target.Account || who.VerifiedEmail == nil || !*who.VerifiedEmail {
		return fail(ReadFailureIdentity)
	}
	projectHTTP, err := makeClient("project")
	if err != nil {
		return fail(ReadFailureIdentity)
	}
	resource, err := resourcemanager.NewService(ctx, option.WithHTTPClient(projectHTTP), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return fail(ReadFailureIdentity)
	}
	project, err := resource.Projects.Get(target.Project).Fields("projectId,projectNumber,lifecycleState").Context(ctx).Do()
	if err != nil || ctx.Err() != nil {
		return googleProjectIdentity{}, googleIdentityCallFailure(ctx, err)
	}
	if project == nil || project.ProjectId != target.Project || project.ProjectNumber <= 0 || project.LifecycleState != "ACTIVE" {
		return fail(ReadFailureIdentity)
	}
	number := strconv.FormatInt(project.ProjectNumber, 10)
	if target.ProjectNumber != "" && target.ProjectNumber != number {
		return fail(ReadFailureIdentity)
	}
	verified := googleProjectIdentity{Account: who.Email, Project: project.ProjectId, ProjectNumber: number}
	r.remember(target, creds, verified, started, mutations)
	return verified, nil
}

// quotaProjectMismatch is fixed text: it names neither project.
const quotaProjectMismatch = "the quota project in Application Default Credentials is not the selected project; run: gcloud auth application-default set-quota-project PROJECT_ID"

func noGoogleIdentityRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (r *googleIdentityReader) credentials(target googleIdentityTarget) (*auth.Credentials, error) {
	if r.metadata != nil {
		return r.metadata.credentials()
	}
	// Explicit file/target selection must not silently compete with ambient ADC
	// or a quota override. Neither metadata credentials nor another file is tried.
	if !filepath.IsAbs(r.filename) || os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != "" || os.Getenv("GOOGLE_CLOUD_QUOTA_PROJECT") != "" {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	file, err := os.Open(r.filename)
	if err != nil {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > googleIdentityLimit {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	raw, err := io.ReadAll(io.LimitReader(file, googleIdentityLimit+1))
	if err != nil || len(raw) > googleIdentityLimit {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	defer clear(raw)
	var config struct {
		Type         string `json:"type"`
		Account      string `json:"account"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RefreshToken string `json:"refresh_token"`
		QuotaProject string `json:"quota_project_id"`
		Universe     string `json:"universe_domain"`
	}
	if decodeVersionJSON(raw, &config) != nil || config.Type != "authorized_user" ||
		config.ClientID == "" || config.ClientSecret == "" || config.RefreshToken == "" || (config.Account != "" && config.Account != target.Account) ||
		(config.Universe != "" && config.Universe != "googleapis.com") {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	if config.QuotaProject != target.Project {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "GoogleProjectIdentityV1", processReason: quotaProjectMismatch}
	}
	// Validate exact field names before the official credential decoder can
	// accept aliases that conceal conflicting principal or quota evidence.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	for key := range fields {
		switch key {
		case "type", "account", "client_id", "client_secret", "refresh_token", "quota_project_id", "universe_domain":
		default:
			return nil, googleIdentityFailure(ReadFailureIdentity)
		}
	}
	digest := sha256.Sum256(raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.creds != nil && r.digest == digest {
		return r.creds, nil
	}
	client := &http.Client{Transport: googleIdentityHTTP{base: r.base, kind: "token"}, Timeout: 30 * time.Second, CheckRedirect: noGoogleIdentityRedirect}
	loaded, err := credentials.NewCredentialsFromJSON(credentials.AuthorizedUser, raw, &credentials.DetectOptions{
		Scopes:   []string{"https://www.googleapis.com/auth/cloud-platform", oauth.UserinfoEmailScope},
		TokenURL: "https://oauth2.googleapis.com/token", Client: client,
		DisableAsyncRefresh: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	// Retain the official refreshable token provider, not raw credential JSON or
	// an implicit quota provider. Each Cloud request sets its verified quota.
	r.creds = auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: loaded.TokenProvider})
	r.digest = digest
	return r.creds, nil
}

// Restrict the credential-bearing transport before network dispatch and bound
// success/error bodies before official decoders or diagnostics consume them.
// Generated client methods make one API attempt; only the shared base
// transport resends a transiently failed read (providerReadRetry).
type googleIdentityHTTP struct {
	base    http.RoundTripper
	kind    string
	project string
}

func (t googleIdentityHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google identity transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Fragment != "" {
		return nil, invalid
	}
	wantHost, wantPath, wantMethod := "", "", http.MethodGet
	switch t.kind {
	case "token":
		wantHost, wantPath, wantMethod = "oauth2.googleapis.com", "/token", http.MethodPost
	case "identity":
		wantHost, wantPath = "www.googleapis.com", "/oauth2/v2/userinfo"
	case "project":
		wantHost, wantPath = "cloudresourcemanager.googleapis.com", "/v1/projects/"+t.project
	default:
		return nil, invalid
	}
	if request.Method != wantMethod || request.URL.Host != wantHost || request.URL.EscapedPath() != wantPath ||
		(request.Host != "" && request.Host != wantHost) || request.Context().Err() != nil {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return nil, invalid
	}
	if response == nil || response.Body == nil {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, googleIdentityLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > googleIdentityLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var wire any = &map[string]json.RawMessage{}
		if t.kind == "identity" {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return nil, invalid
			}
			for key := range fields {
				if key != "email" && key != "verified_email" {
					return nil, invalid
				}
			}
			wire = &struct {
				Email         string `json:"email"`
				VerifiedEmail *bool  `json:"verified_email"`
			}{}
		}
		if t.kind == "project" {
			// Validate the provider's original decimal representation before
			// the generated int64 decoder can normalize a noncanonical value.
			if _, err := verifiedProjectNumber(raw, t.project); err != nil {
				return nil, invalid
			}
			wire = &projectWire{}
		}
		if decodeVersionJSON(raw, wire) != nil {
			return nil, invalid
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// googleIdentitySnapshot builds the internal identity envelope from official
// API reads only. It runs no local Cloud SDK process and records no SDK
// version. Guard-bearing snapshots use the same verified credentials for both
// reads.
func (c *ReadClient) googleIdentitySnapshot(ctx context.Context, target sdkIdentitySnapshotTarget) (runner.Result, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return runner.Result{}, googleIdentityFailure(ReadFailureInvalid)
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	selected := googleIdentityTarget{Account: target.Account, Project: target.Project}
	if target.Guard != nil {
		selected.ProjectNumber = target.Guard.ProjectNumber
	}
	creds, err := c.googleIdentity.identityCredentials(bounded, selected)
	if err != nil {
		return runner.Result{}, err
	}
	defer c.googleIdentity.closeIdle()
	identity, err := c.googleIdentity.readWithCredentials(bounded, selected, creds)
	if err != nil {
		return runner.Result{}, err
	}
	raw, err := json.Marshal(map[string]any{
		"accounts":      []map[string]string{{"account": identity.Account}},
		"configuration": map[string]any{"core": map[string]string{"account": identity.Account, "project": identity.Project}, "auth": map[string]string{"impersonate_service_account": ""}},
		"project":       projectWire{ProjectID: identity.Project, ProjectNumber: identity.ProjectNumber, LifecycleState: "ACTIVE"},
	})
	if err != nil {
		return runner.Result{}, googleIdentityFailure(ReadFailureIdentity)
	}
	if bounded.Err() != nil {
		return runner.Result{}, googleIdentityFailure(ReadFailureProcess)
	}
	if target.Guard != nil {
		policy, err := c.googleIdentity.backupDenyPolicyWithCredentials(bounded, googleBackupDenyTarget{Identity: selected, PolicyID: target.Guard.PolicyID}, creds)
		if err != nil {
			return runner.Result{}, err
		}
		raw, err = json.Marshal(map[string]json.RawMessage{"identity": raw, "guard": policy})
		if err != nil {
			return runner.Result{}, googleIdentityFailure(ReadFailureIdentity)
		}
	}
	if bounded.Err() != nil {
		return runner.Result{}, googleIdentityFailure(ReadFailureProcess)
	}
	if len(raw) > googleIdentityLimit {
		return runner.Result{}, googleIdentityFailure(ReadFailureIdentity)
	}
	return runner.Result{Stdout: raw}, nil
}

// bootstrapProject selects its transport before dispatch. The typed Go path
// keeps the former project read's short reuse window and mutation invalidation;
// a failed official-client observation never falls back to a legacy API call.
func (c *ReadClient) bootstrapProject(ctx context.Context, common commandContext) ([]byte, error) {
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleIdentityFailure(ReadFailureInvalid)
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project}
	result, err := c.reusedReadFor(ctx, "google-bootstrap-project", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		identity, err := c.googleIdentity.Read(bounded, target)
		if err != nil {
			return runner.Result{}, err
		}
		raw, err := json.Marshal(projectWire{ProjectID: identity.Project, ProjectNumber: identity.ProjectNumber, LifecycleState: "ACTIVE"})
		if err != nil || bounded.Err() != nil {
			return runner.Result{}, googleIdentityFailure(ReadFailureIdentity)
		}
		return runner.Result{Stdout: raw}, nil
	})
	return result.Stdout, err
}
