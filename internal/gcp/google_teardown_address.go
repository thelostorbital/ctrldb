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
	"math/big"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	computejson "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

func (c *ReadClient) readTeardownAddress(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || target.Kind != "compute-address" || !target.validRead() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownAddress(bounded, target)
}

func (r *googleIdentityReader) teardownAddress(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || target.Kind != "compute-address" || !target.validRead() {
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
	transport := &googleTeardownAddressHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	client, err := compute.NewAddressesRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer func() { _ = client.Close() }()
	// Retain the full provider response before protobuf decoding discards
	// unknown fields or rejects future enum strings accepted by the SDK.
	_, _ = client.Get(ctx, &computepb.GetAddressRequest{Project: target.Project, Region: target.Scope, Address: target.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownAddressHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownAddressHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || t.target.Kind != "compute-address" || !t.target.validRead() || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/compute/v1/projects/"+t.target.Project+"/regions/"+t.target.Scope+"/addresses/"+t.target.Name || req.URL.RawQuery != "" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
		t.raw, err = googleTeardownAddressJSON(raw)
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

// Preserve the complete provider object and unknown fields. The domain compares
// id/name without persisting or hashing the provider JSON. Keep the SDK's exact
// uint64 identity representation and omission of empty repeated fields.
func googleTeardownAddressJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	text := string(bytes.TrimSpace(fields["id"]))
	if len(text) > 0 && text[0] == '"' {
		if json.Unmarshal(fields["id"], &text) != nil {
			return nil, errTeardown
		}
	}
	id, err := strconv.ParseUint(text, 10, 64)
	if err != nil || id == 0 {
		return nil, errTeardown
	}
	fields["id"] = json.RawMessage(strconv.Quote(strconv.FormatUint(id, 10)))
	if value, ok := fields["prefixLength"]; ok {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			delete(fields, "prefixLength")
		} else {
			text := string(bytes.TrimSpace(value))
			if len(text) > 0 && text[0] == '"' {
				if json.Unmarshal(value, &text) != nil {
					return nil, errTeardown
				}
			}
			n, ok := new(big.Int).SetString(text, 10)
			if !ok {
				return nil, errTeardown
			}
			fields["prefixLength"] = json.RawMessage(n.String())
		}
	}
	if value, ok := fields["users"]; ok {
		var users []json.RawMessage
		if json.Unmarshal(value, &users) != nil {
			return nil, errTeardown
		}
		for _, user := range users {
			if bytes.Equal(bytes.TrimSpace(user), []byte("null")) {
				return nil, errTeardown
			}
		}
		if len(users) == 0 {
			delete(fields, "users")
		}
	}
	if value, ok := fields["labels"]; ok && (bytes.Equal(bytes.TrimSpace(value), []byte("null")) || bytes.Equal(bytes.TrimSpace(value), []byte("[]"))) {
		delete(fields, "labels")
	}
	if value, ok := fields["labelFingerprint"]; ok {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			delete(fields, "labelFingerprint")
		} else {
			var fingerprint string
			if json.Unmarshal(value, &fingerprint) != nil {
				return nil, errTeardown
			}
			decoded, err := base64.URLEncoding.DecodeString(fingerprint)
			if err != nil {
				decoded, err = base64.StdEncoding.DecodeString(fingerprint)
			}
			if err != nil {
				return nil, errTeardown
			}
			fields["labelFingerprint"] = json.RawMessage(strconv.Quote(base64.URLEncoding.EncodeToString(decoded)))
		}
	}

	// The SDK accepts arbitrary integer prefix lengths. This optional field is
	// not an identity input; validate its integer syntax above without narrowing
	// it to the official Go model's int64 storage type.
	prefix, hasPrefix := fields["prefixLength"]
	delete(fields, "prefixLength")
	validation, validationErr := json.Marshal(fields)
	if hasPrefix {
		fields["prefixLength"] = prefix
	}
	normalized, err := json.Marshal(fields)
	var wire computejson.Address
	if err != nil || validationErr != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(validation, &wire) != nil || wire.Id == 0 || !networkNamePattern.MatchString(wire.Name) {
		return nil, errTeardown
	}
	return normalized, nil
}
