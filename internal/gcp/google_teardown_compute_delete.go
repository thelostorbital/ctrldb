// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

// googleTeardownComputeRequest is the one HTTP request the official client
// must send for a recorded Compute teardown target.
type googleTeardownComputeRequest struct {
	method, path, query string
}

func googleTeardownComputeRequestFor(target teardownTarget) (googleTeardownComputeRequest, bool) {
	if !target.validDelete() {
		return googleTeardownComputeRequest{}, false
	}
	if _, compute := teardownComputeScope[target.Kind]; !compute {
		return googleTeardownComputeRequest{}, false
	}
	project := "/compute/v1/projects/" + target.Project
	request := googleTeardownComputeRequest{method: http.MethodDelete, query: "requestId=" + target.RequestID}
	switch target.Kind {
	case "compute-firewall":
		request.path = project + "/global/firewalls/" + target.Name
	case "compute-network":
		request.path = project + "/global/networks/" + target.Name
	case "compute-address":
		request.path = project + "/regions/" + target.Scope + "/addresses/" + target.Name
	case "compute-router":
		request.path = project + "/regions/" + target.Scope + "/routers/" + target.Name
	case "compute-subnetwork":
		request.path = project + "/regions/" + target.Scope + "/subnetworks/" + target.Name
	case "compute-instance":
		request.path = project + "/zones/" + target.Scope + "/instances/" + target.Name
	case "compute-disk":
		request.path = project + "/zones/" + target.Scope + "/disks/" + target.Name
	case "compute-instance-protection":
		request.method = http.MethodPost
		request.path = project + "/zones/" + target.Scope + "/instances/" + target.Name + "/setDeletionProtection"
		request.query = "deletionProtection=false&" + request.query
	default:
		return googleTeardownComputeRequest{}, false
	}
	return request, true
}

func (c *ReadClient) deleteTeardownCompute(ctx context.Context, runtime sdkRuntime, target teardownTarget) ([]byte, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || sdkCallTimeout <= 0 || sdkCallTimeout > defaultSDKCallTimeout {
		return nil, errTeardown
	}
	if _, ok := googleTeardownComputeRequestFor(target); !ok {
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
	return c.googleIdentity.deleteTeardownCompute(bounded, target)
}

func (r *googleIdentityReader) deleteTeardownCompute(ctx context.Context, target teardownTarget) ([]byte, error) {
	expected, ok := googleTeardownComputeRequestFor(target)
	if ctx == nil || ctx.Err() != nil || !ok {
		return nil, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errTeardown
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownComputeDeleteHTTP{base: r.base, target: target, expected: expected}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	options := []option.ClientOption{option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	// Retain the full provider response before protobuf decoding discards
	// unknown fields or rejects future enum strings accepted by the SDK.
	_ = googleTeardownComputeDispatch(ctx, options, target)
	if ctx.Err() != nil || !transport.observed {
		return bytes.Clone(transport.raw), errTeardown
	}
	return bytes.Clone(transport.raw), nil
}

// googleTeardownComputeDispatch issues the one official-client call for the
// target's kind. The generated client never retries; its decoding result is
// advisory because the transport keeps the authoritative response.
func googleTeardownComputeDispatch(ctx context.Context, options []option.ClientOption, target teardownTarget) error {
	noRetry := []gax.CallOption{gax.WithRetry(func() gax.Retryer { return nil }), gax.WithTimeout(20 * time.Second)}
	requestID := &target.RequestID
	switch target.Kind {
	case "compute-firewall":
		client, err := compute.NewFirewallsRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteFirewallRequest{Project: target.Project, Firewall: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-network":
		client, err := compute.NewNetworksRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteNetworkRequest{Project: target.Project, Network: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-address":
		client, err := compute.NewAddressesRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteAddressRequest{Project: target.Project, Region: target.Scope, Address: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-router":
		client, err := compute.NewRoutersRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteRouterRequest{Project: target.Project, Region: target.Scope, Router: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-subnetwork":
		client, err := compute.NewSubnetworksRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteSubnetworkRequest{Project: target.Project, Region: target.Scope, Subnetwork: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-instance", "compute-instance-protection":
		client, err := compute.NewInstancesRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		if target.Kind == "compute-instance-protection" {
			disabled := false
			_, err = client.SetDeletionProtection(ctx, &computepb.SetDeletionProtectionInstanceRequest{Project: target.Project, Zone: target.Scope, Resource: target.Name, DeletionProtection: &disabled, RequestId: requestID}, noRetry...)
			return err
		}
		_, err = client.Delete(ctx, &computepb.DeleteInstanceRequest{Project: target.Project, Zone: target.Scope, Instance: target.Name, RequestId: requestID}, noRetry...)
		return err
	case "compute-disk":
		client, err := compute.NewDisksRESTClient(ctx, options...)
		if err != nil {
			return err
		}
		defer func() { _ = client.Close() }()
		_, err = client.Delete(ctx, &computepb.DeleteDiskRequest{Project: target.Project, Zone: target.Scope, Disk: target.Name, RequestId: requestID}, noRetry...)
		return err
	}
	return errTeardown
}

// This transport issues exactly one mutation. It captures a complete successful
// response before checking cancellation so the caller can journal uncertain results.
type googleTeardownComputeDeleteHTTP struct {
	base     http.RoundTripper
	target   teardownTarget
	expected googleTeardownComputeRequest
	used     atomic.Bool
	observed bool
	raw      []byte
}

func (t *googleTeardownComputeDeleteHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	expected, ok := googleTeardownComputeRequestFor(t.target)
	if !ok || expected != t.expected || req == nil || req.URL == nil || req.Method != expected.method || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != expected.path || req.URL.RawQuery != expected.query || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	res, dispatchErr := t.base.RoundTrip(req)
	if res == nil || res.Body == nil {
		return nil, errTeardown
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, teardownDeleteResponseLimit+1))
	closeErr := res.Body.Close()
	if res.StatusCode == http.StatusOK && readErr == nil && len(raw) <= teardownDeleteResponseLimit {
		normalized, err := googleTeardownDeleteOperationJSON(raw)
		if err == nil {
			t.raw = normalized
		}
	}
	if dispatchErr != nil || readErr != nil || closeErr != nil || req.Context().Err() != nil || len(t.raw) == 0 {
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}
