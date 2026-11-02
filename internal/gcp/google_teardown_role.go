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
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

func (c *ReadClient) readTeardownRole(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !validGoogleTeardownRoleTarget(target) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return teardownObservation{}, errTeardown
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return teardownObservation{}, errTeardown
	}
	// The legacy SDK request had a 20-second cap. Teardown observations are
	// always fresh, including consecutive absence and post-delete checks.
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.teardownRole(bounded, target)
}

func (r *googleIdentityReader) teardownRole(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleTeardownRoleTarget(target) {
		return teardownObservation{}, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return teardownObservation{}, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownRoleHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	// The official client dispatches the recorded project role lookup.
	// Preserve the full bounded response before typed decoding drops future fields.
	_, _ = api.Projects.Roles.Get(target.Name).Context(ctx).Do()
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownRoleHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownRoleHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !validGoogleTeardownRoleTarget(t.target) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errTeardown
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if err != nil || closeErr != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, errTeardown
	}
	switch res.StatusCode {
	case http.StatusNotFound:
		t.absent = true
		t.raw = json.RawMessage("null")
	case http.StatusOK:
		t.raw, err = googleTeardownRoleJSON(raw)
		if err != nil {
			return nil, errTeardown
		}
	default:
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// Preserve optional false/empty values and future fields without reserializing
// the generated response. The original name/deleted/etag checks govern deletion.
func googleTeardownRoleJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	for _, key := range []string{"name", "title", "description", "etag", "deleted", "includedPermissions"} {
		if bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			delete(fields, key)
		}
	}
	if value, ok := fields["etag"]; ok {
		var text string
		if json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		decoded, err := base64.URLEncoding.DecodeString(text)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, errTeardown
		}
		fields["etag"] = json.RawMessage(strconv.Quote(base64.URLEncoding.EncodeToString(decoded)))
	}
	if value, ok := fields["includedPermissions"]; ok {
		var items []string
		if len(value) > 0 && value[0] == '"' {
			var item string
			if json.Unmarshal(value, &item) != nil {
				return nil, errTeardown
			}
			items = []string{item}
		} else {
			var rawItems []json.RawMessage
			if json.Unmarshal(value, &rawItems) != nil {
				return nil, errTeardown
			}
			for _, item := range rawItems {
				if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
					return nil, errTeardown
				}
			}
			if json.Unmarshal(value, &items) != nil {
				return nil, errTeardown
			}
		}
		if len(items) == 0 {
			delete(fields, "includedPermissions")
		} else {
			fields["includedPermissions"], _ = json.Marshal(items)
		}
	}
	// The SDK preserves future enum values. The JSON client models stage as a
	// string, so validate the other known fields separately without discarding it.
	stage, hasStage := fields["stage"]
	delete(fields, "stage")
	known, err := json.Marshal(fields)
	var role iam.Role
	if err != nil || json.Unmarshal(known, &role) != nil {
		return nil, errTeardown
	}
	if hasStage {
		normalized, err := googleTeardownRoleStage(stage)
		if err != nil {
			return nil, errTeardown
		}
		fields["stage"] = normalized
	}
	normalized, err := json.Marshal(fields)
	if err != nil || int64(len(normalized)) > readStdoutLimit {
		return nil, errTeardown
	}
	return normalized, nil
}

func validGoogleTeardownRoleTarget(t teardownTarget) bool {
	prefix := "projects/" + t.Project + "/roles/"
	return t.Kind == "iam-role" && t.validRead() && strings.HasPrefix(t.Name, prefix) && iamRoleIDPattern.MatchString(strings.TrimPrefix(t.Name, prefix))
}

func googleTeardownRoleStage(raw json.RawMessage) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		return raw, nil
	}
	if len(raw) > 0 && raw[0] == '"' {
		var stage string
		if json.Unmarshal(raw, &stage) != nil || stage == "" {
			return nil, errTeardown
		}
		return raw, nil
	}
	number, err := strconv.ParseInt(string(raw), 10, 32)
	if err != nil || number == 0 {
		return nil, errTeardown
	}
	if stage, ok := map[int64]string{1: "BETA", 2: "GA", 3: "DEPRECATED", 4: "DISABLED", 5: "EAP"}[number]; ok {
		return json.RawMessage(strconv.Quote(stage)), nil
	}
	return json.RawMessage(strconv.FormatInt(number, 10)), nil
}
