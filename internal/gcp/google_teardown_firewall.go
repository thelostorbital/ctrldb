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

func (c *ReadClient) readTeardownFirewall(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || target.Kind != "compute-firewall" || !target.validRead() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownFirewall(bounded, target)
}

func (r *googleIdentityReader) teardownFirewall(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || target.Kind != "compute-firewall" || !target.validRead() {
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
	transport := &googleTeardownFirewallHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	client, err := compute.NewFirewallsRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer func() { _ = client.Close() }()
	// Retain the full provider response before protobuf decoding discards
	// unknown fields or rejects future enum strings accepted by the SDK.
	_, _ = client.Get(ctx, &computepb.GetFirewallRequest{Project: target.Project, Firewall: target.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownFirewallHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownFirewallHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || t.target.Kind != "compute-firewall" || !t.target.validRead() || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/compute/v1/projects/"+t.target.Project+"/global/firewalls/"+t.target.Name || req.URL.RawQuery != "" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
		t.raw, err = googleTeardownFirewallJSON(raw)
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

// Firewall observations enter teardownIdentify, which compares the original
// id and name; their raw JSON is not persisted in firewall teardown records.
// Preserve the full object (including future fields), normalize SDK numeric
// fields without floating-point conversion, and validate known fields with
// the official JSON response type. Do not reserialize that type or protobuf.
func googleTeardownFirewallJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	number := func(key string, bits int, unsigned bool) bool {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return key != "id"
		}
		text := string(value)
		if len(text) > 0 && text[0] == '"' {
			if json.Unmarshal(value, &text) != nil {
				return false
			}
		}
		if unsigned {
			n, err := strconv.ParseUint(text, 10, bits)
			if err != nil || n == 0 {
				return false
			}
			fields[key] = json.RawMessage(strconv.Quote(strconv.FormatUint(n, 10)))
		} else {
			n, err := strconv.ParseInt(text, 10, bits)
			if err != nil {
				return false
			}
			fields[key] = json.RawMessage(strconv.FormatInt(n, 10))
		}
		return true
	}
	if !number("id", 64, true) || !number("priority", 32, false) {
		return nil, errTeardown
	}
	for _, key := range []string{"kind", "name", "creationTimestamp", "description", "network", "priority", "disabled", "selfLink", "logConfig", "allowed", "denied", "sourceRanges", "destinationRanges", "sourceTags", "targetTags", "sourceServiceAccounts", "targetServiceAccounts"} {
		if bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			delete(fields, key)
		}
	}
	for _, key := range []string{"allowed", "denied", "sourceRanges", "destinationRanges", "sourceTags", "targetTags", "sourceServiceAccounts", "targetServiceAccounts"} {
		if value, ok := fields[key]; ok {
			var items []json.RawMessage
			if json.Unmarshal(value, &items) != nil {
				return nil, errTeardown
			}
			for i, item := range items {
				if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
					return nil, errTeardown
				}
				if key != "allowed" && key != "denied" {
					continue
				}
				var rule map[string]json.RawMessage
				if json.Unmarshal(item, &rule) != nil || rule == nil {
					return nil, errTeardown
				}
				if bytes.Equal(bytes.TrimSpace(rule["IPProtocol"]), []byte("null")) {
					delete(rule, "IPProtocol")
				}
				if ports, ok := rule["ports"]; ok {
					var values []json.RawMessage
					if json.Unmarshal(ports, &values) != nil {
						return nil, errTeardown
					}
					for _, value := range values {
						if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
							return nil, errTeardown
						}
					}
					if len(values) == 0 {
						delete(rule, "ports")
					}
				}
				var err error
				items[i], err = json.Marshal(rule)
				if err != nil {
					return nil, errTeardown
				}
			}
			if len(items) == 0 {
				delete(fields, key)
			} else {
				encoded, err := json.Marshal(items)
				if err != nil {
					return nil, errTeardown
				}
				fields[key] = encoded
			}
		}
	}
	if value, ok := fields["logConfig"]; ok {
		var config map[string]json.RawMessage
		if json.Unmarshal(value, &config) != nil || config == nil {
			return nil, errTeardown
		}
		if bytes.Equal(bytes.TrimSpace(config["enable"]), []byte("null")) {
			delete(config, "enable")
		}
		encoded, err := json.Marshal(config)
		if err != nil {
			return nil, errTeardown
		}
		fields["logConfig"] = encoded
	}
	normalized, err := json.Marshal(fields)
	var wire computejson.Firewall
	if err != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(normalized, &wire) != nil || wire.Id == 0 || !networkNamePattern.MatchString(wire.Name) {
		return nil, errTeardown
	}
	return normalized, nil
}
