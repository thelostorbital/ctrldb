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
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	iampb "cloud.google.com/go/iam/apiv1/iampb"
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const escrowSecretPolicyLimit = 256 << 10

type googleEscrowSecretPolicyTarget struct {
	Identity googleIdentityTarget
	Secret   string
}

func (t googleEscrowSecretPolicyTarget) resource() string {
	return "projects/" + t.Identity.Project + "/secrets/" + t.Secret
}

func (c *ReadClient) readEscrowSecretPolicy(ctx context.Context, common commandContext, name string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !validTeardownSecretID(name) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errEscrowIAM
	}
	target := googleEscrowSecretPolicyTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, name}
	result, err := c.reusedReadFor(ctx, "google-escrow-secret-policy", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.escrowSecretPolicy(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return nil, errEscrowIAM
	}
	return result.Stdout, nil
}

func (r *googleIdentityReader) escrowSecretPolicy(ctx context.Context, target googleEscrowSecretPolicyTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !validTeardownSecretID(target.Secret) {
		return nil, errEscrowIAM
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, errEscrowIAM
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, errEscrowIAM
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleEscrowSecretPolicyHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errEscrowIAM
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	client, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errEscrowIAM
	}
	defer func() { _ = client.Close() }()
	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{Resource: target.resource(), Options: &iampb.GetPolicyOptions{RequestedPolicyVersion: 3}}, gax.WithTimeout(30*time.Second), gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || policy == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errEscrowIAM
	}
	// Preserve the SDK representation captured before protobuf decoding. Domain
	// grants and the canonical observation digest remain the caller's decision.
	return bytes.Clone(transport.raw), nil
}

type googleEscrowSecretPolicyHTTP struct {
	base   http.RoundTripper
	target googleEscrowSecretPolicyTarget
	used   atomic.Bool
	raw    []byte
}

func (t *googleEscrowSecretPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !runProjectPattern.MatchString(t.target.Identity.Project) || !validTeardownSecretID(t.target.Secret) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource()+":getIamPolicy" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil {
		return nil, errEscrowIAM
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" || len(q["options.requestedPolicyVersion"]) != 1 || q.Get("options.requestedPolicyVersion") != "3" || t.used.Swap(true) {
		return nil, errEscrowIAM
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errEscrowIAM
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, escrowSecretPolicyLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || req.Context().Err() != nil || res.StatusCode != http.StatusOK {
		return nil, errEscrowIAM
	}
	normalized, err := googleEscrowSecretPolicyJSON(raw)
	if err != nil {
		return nil, errEscrowIAM
	}
	t.raw = normalized
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// canonicalSecretPolicyEtag returns a secret policy etag in the URL-safe
// base64 form secret policy readbacks carry. setIamPolicy answers with the
// standard alphabet ("BwZiNG8/eXQ=" vs "BwZiNG8_eXQ=", live attempt 105), so
// the same etag compared as text differs whenever it holds '/' or '+'.
func canonicalSecretPolicyEtag(etag string) (string, bool) {
	decoded, err := base64.URLEncoding.DecodeString(etag)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(etag)
	}
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	return base64.URLEncoding.EncodeToString(decoded), true
}

func googleEscrowSecretPolicyJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) || !backupAuditExactJSON(raw, "bindings role members etag version") {
		return nil, errEscrowIAM
	}
	policy, err := iamParsePolicy(raw)
	if err != nil {
		// An unbound secret's policy carries only its etag (version absent or
		// 1), as Secret Manager returns it before the first grant.
		if policy, err = parseEmptySecretPolicy(raw); err != nil {
			return nil, errEscrowIAM
		}
	}
	etag, ok := canonicalSecretPolicyEtag(policy.Etag)
	if !ok {
		return nil, errEscrowIAM
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, errEscrowIAM
	}
	fields["etag"], err = json.Marshal(etag)
	if err != nil {
		return nil, errEscrowIAM
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, errEscrowIAM
	}
	out, err := legacyProjectPolicyJSON(encoded)
	if err != nil || len(out) > escrowSecretPolicyLimit {
		return nil, errEscrowIAM
	}
	return out, nil
}
