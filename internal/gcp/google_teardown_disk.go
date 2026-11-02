// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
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

func (c *ReadClient) readTeardownDisk(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || target.Kind != "compute-disk" || !target.validRead() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownDisk(bounded, target)
}

func (r *googleIdentityReader) teardownDisk(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || target.Kind != "compute-disk" || !target.validRead() {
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
	transport := &googleTeardownDiskHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	client, err := compute.NewDisksRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer func() { _ = client.Close() }()
	// Retain the full provider response before protobuf decoding discards
	// unknown fields or rejects future enum strings accepted by the SDK.
	_, _ = client.Get(ctx, &computepb.GetDiskRequest{Project: target.Project, Zone: target.Scope, Disk: target.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownDiskHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownDiskHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || t.target.Kind != "compute-disk" || !t.target.validRead() || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/compute/v1/projects/"+t.target.Project+"/zones/"+t.target.Scope+"/disks/"+t.target.Name || req.URL.RawQuery != "" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
		t.raw, err = googleTeardownDiskJSON(raw)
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

// Retain unknown fields and the complete provider object. Only numeric wire
// representation is normalized here; teardownIdentify and teardownInstanceDisks
// retain responsibility for recorded identity and attachment comparisons. These
// consumers do not persist or hash the provider JSON.
func googleTeardownDiskJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	integer := func(raw json.RawMessage, unsigned bool) (json.RawMessage, error) {
		text := string(bytes.TrimSpace(raw))
		if len(text) > 0 && text[0] == '"' {
			if json.Unmarshal(raw, &text) != nil {
				return nil, errTeardown
			}
		}
		if unsigned {
			n, err := strconv.ParseUint(text, 10, 64)
			if err != nil || n == 0 {
				return nil, errTeardown
			}
			return json.RawMessage(strconv.Quote(strconv.FormatUint(n, 10))), nil
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, errTeardown
		}
		return json.RawMessage(strconv.Quote(strconv.FormatInt(n, 10))), nil
	}
	for _, key := range []string{"id", "sizeGb", "physicalBlockSizeBytes", "provisionedIops", "provisionedThroughput"} {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			if key == "id" {
				return nil, errTeardown
			}
			delete(fields, key)
			continue
		}
		normalized, err := integer(value, key == "id")
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	for _, key := range []string{"users", "licenses", "licenseCodes", "guestOsFeatures", "replicaZones", "resourcePolicies"} {
		value, ok := fields[key]
		if !ok {
			continue
		}
		var items []json.RawMessage
		if json.Unmarshal(value, &items) != nil {
			return nil, errTeardown
		}
		for i, item := range items {
			if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
				return nil, errTeardown
			}
			if key == "licenseCodes" {
				var err error
				items[i], err = integer(item, false)
				if err != nil {
					return nil, errTeardown
				}
			}
		}
		if len(items) == 0 {
			delete(fields, key)
		} else {
			value, err := json.Marshal(items)
			if err != nil {
				return nil, errTeardown
			}
			fields[key] = value
		}
	}
	normalized, err := json.Marshal(fields)
	var wire computejson.Disk
	if err != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(normalized, &wire) != nil || wire.Id == 0 || !networkNamePattern.MatchString(wire.Name) {
		return nil, errTeardown
	}
	return normalized, nil
}
