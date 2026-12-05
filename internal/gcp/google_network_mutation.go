// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var errGoogleNetworkMutation = errors.New("google network mutation refused or uncertain")

const (
	googleNetworkInsert = "insert"
	googleNetworkNAT    = "nat"
	googleNetworkDelete = "delete"
)

const googleNetworkCreationProjection = "id,name,selfLink,creationTimestamp"

// googleNetworkPlan is the closed request sequence for one bootstrap network
// mutation: an optional router read (NAT), one mutation, polls of only the
// returned operation, and for an insertion one projected read of the result.
type googleNetworkPlan struct {
	mode           string
	expected       expectedNetworkResource
	incarnationID  string
	project        string
	mutationMethod string
	mutationPath   string
	body           []byte // expected insertion body; nil for delete and NAT
	resourcePath   string // created resource, by name
	operationScope string // "/global/operations/" or "/regions/<r>/operations/"
	routerPath     string // NAT router, by numeric ID
}

func googleNetworkPlanFor(mode string, expected expectedNetworkResource, incarnationID string) (googleNetworkPlan, bool) {
	fail := func() (googleNetworkPlan, bool) { return googleNetworkPlan{}, false }
	c := expected.command
	if !accountPattern.MatchString(c.account) || !runProjectPattern.MatchString(c.project) {
		return fail()
	}
	base := "/compute/v1/projects/" + c.project
	plan := googleNetworkPlan{mode: mode, expected: expected, incarnationID: incarnationID, project: c.project, operationScope: base + "/global/operations/"}
	regional := func() bool {
		if !networkRegionPattern.MatchString(c.region) {
			return false
		}
		plan.operationScope = base + "/regions/" + c.region + "/operations/"
		return true
	}
	networkLink := "https://www.googleapis.com/compute/v1/projects/" + c.project + "/global/networks/" + expected.vpc
	name := expected.resource.Name
	switch mode {
	case googleNetworkInsert:
		if !networkNamePattern.MatchString(name) || incarnationID != "" {
			return fail()
		}
		var body any
		switch expected.resource.Kind {
		case bootstrap.ResourceNetwork:
			plan.mutationPath, plan.resourcePath = base+"/global/networks", base+"/global/networks/"+name
			body = map[string]any{"name": name, "description": networkOwnershipDescription(expected.resource), "autoCreateSubnetworks": false, "routingConfig": map[string]string{"routingMode": "REGIONAL"}}
		case bootstrap.ResourceSubnetwork:
			if !regional() || !networkNamePattern.MatchString(expected.vpc) || !canonicalPrivateIPv4Prefix(expected.cidr) {
				return fail()
			}
			plan.mutationPath, plan.resourcePath = base+"/regions/"+c.region+"/subnetworks", base+"/regions/"+c.region+"/subnetworks/"+name
			body = map[string]any{"name": name, "network": networkLink, "ipCidrRange": expected.cidr, "privateIpGoogleAccess": true}
		case bootstrap.ResourceRouter:
			if !regional() || !networkNamePattern.MatchString(expected.vpc) {
				return fail()
			}
			plan.mutationPath, plan.resourcePath = base+"/regions/"+c.region+"/routers", base+"/regions/"+c.region+"/routers/"+name
			body = map[string]any{"name": name, "network": networkLink}
		case bootstrap.ResourceFirewall:
			f := expected.firewall
			if f.name != name || f.network != expected.vpc || !networkNamePattern.MatchString(f.network) || f.port <= 0 || f.port > 65535 || len(f.targetTags) == 0 || (f.sourceRange == "") == (f.sourceTag == "") || f.description == "" {
				return fail()
			}
			plan.mutationPath, plan.resourcePath = base+"/global/firewalls", base+"/global/firewalls/"+name
			rule := map[string]any{"name": name, "description": f.description, "network": "https://www.googleapis.com/compute/v1/projects/" + c.project + "/global/networks/" + f.network,
				"allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []string{strconv.Itoa(f.port)}}}, "targetTags": f.targetTags, "direction": "INGRESS", "priority": 1000}
			if f.sourceRange != "" {
				rule["sourceRanges"] = []string{f.sourceRange}
			} else {
				rule["sourceTags"] = []string{f.sourceTag}
			}
			body = rule
		default:
			return fail()
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return fail()
		}
		plan.mutationMethod, plan.body = http.MethodPost, raw
	case googleNetworkNAT:
		if expected.resource.Kind != bootstrap.ResourceNAT || !networkNamePattern.MatchString(name) || !validNetworkID(incarnationID) || !regional() {
			return fail()
		}
		plan.routerPath = base + "/regions/" + c.region + "/routers/" + incarnationID
		plan.mutationMethod, plan.mutationPath = http.MethodPatch, plan.routerPath
	case googleNetworkDelete:
		if !validNetworkID(incarnationID) {
			return fail()
		}
		switch expected.resource.Kind {
		case bootstrap.ResourceNetwork:
			plan.mutationPath = base + "/global/networks/" + incarnationID
		case bootstrap.ResourceFirewall:
			plan.mutationPath = base + "/global/firewalls/" + incarnationID
		default:
			return fail()
		}
		plan.mutationMethod = http.MethodDelete
	default:
		return fail()
	}
	return plan, true
}

// googleNetworkMutate performs one bootstrap network mutation through the
// official Compute client and waits for its operation, as the pinned command
// did. An insertion returns the command's projected creation list.
func (client *NetworkClient) googleNetworkMutate(ctx context.Context, mode string, expected expectedNetworkResource, incarnationID string) ([]byte, error) {
	plan, ok := googleNetworkPlanFor(mode, expected, incarnationID)
	if client == nil || client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !ok || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, errGoogleNetworkMutation
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	return client.googleIdentity.networkMutate(bounded, plan)
}

func (r *googleIdentityReader) networkMutate(ctx context.Context, plan googleNetworkPlan) ([]byte, error) {
	identity := googleIdentityTarget{Account: plan.expected.command.account, Project: plan.project, ProjectNumber: plan.expected.command.projectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleNetworkMutation
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errGoogleNetworkMutation
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleNetworkMutationHTTP{base: r.base, plan: plan}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{plan.project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleNetworkMutation
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	options := []option.ClientOption{option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	var closers []func() error
	defer func() {
		for _, close := range closers {
			_ = close()
		}
	}()
	op, err := googleNetworkDispatch(ctx, options, plan, noRetry, &closers)
	if err != nil || op == nil {
		return nil, errGoogleNetworkMutation
	}
	// The pinned command waited for the operation before reporting.
	if err := op.Wait(ctx, noRetry); err != nil || !op.Done() || ctx.Err() != nil {
		return nil, errGoogleNetworkMutation
	}
	if proto := op.Proto(); proto == nil || proto.GetError() != nil || proto.GetStatus() != computepb.Operation_DONE {
		return nil, errGoogleNetworkMutation
	}
	if plan.mode != googleNetworkInsert {
		return []byte("[]"), nil
	}
	raw, err := googleNetworkCreated(ctx, options, plan, noRetry, transport)
	if err != nil || ctx.Err() != nil {
		return nil, errGoogleNetworkMutation
	}
	return append(append([]byte("["), raw...), ']'), nil
}

// The clients stay open until the caller has waited on the operation, which
// polls through them; the caller closes them.
func googleNetworkDispatch(ctx context.Context, options []option.ClientOption, plan googleNetworkPlan, call gax.CallOption, closers *[]func() error) (*compute.Operation, error) {
	c := plan.expected.command
	switch plan.mode {
	case googleNetworkDelete:
		if plan.expected.resource.Kind == bootstrap.ResourceFirewall {
			api, err := compute.NewFirewallsRESTClient(ctx, options...)
			if err != nil {
				return nil, err
			}
			*closers = append(*closers, api.Close)
			return api.Delete(ctx, &computepb.DeleteFirewallRequest{Project: plan.project, Firewall: plan.incarnationID}, call)
		}
		api, err := compute.NewNetworksRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		return api.Delete(ctx, &computepb.DeleteNetworkRequest{Project: plan.project, Network: plan.incarnationID}, call)
	case googleNetworkNAT:
		api, err := compute.NewRoutersRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		router, err := api.Get(ctx, &computepb.GetRouterRequest{Project: plan.project, Region: c.region, Router: plan.incarnationID}, call)
		if err != nil || router == nil {
			return nil, errGoogleNetworkMutation
		}
		replacement := proto.Clone(router).(*computepb.Router)
		replacement.Nats = append(replacement.Nats, &computepb.RouterNat{Name: proto.String(plan.expected.resource.Name), SourceSubnetworkIpRangesToNat: proto.String("ALL_SUBNETWORKS_ALL_IP_RANGES"), NatIpAllocateOption: proto.String("AUTO_ONLY")})
		return api.Patch(ctx, &computepb.PatchRouterRequest{Project: plan.project, Region: c.region, Router: plan.incarnationID, RouterResource: replacement}, call)
	}
	switch plan.expected.resource.Kind {
	case bootstrap.ResourceNetwork:
		var network computepb.Network
		if protojson.Unmarshal(plan.body, &network) != nil {
			return nil, errGoogleNetworkMutation
		}
		api, err := compute.NewNetworksRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		return api.Insert(ctx, &computepb.InsertNetworkRequest{Project: plan.project, NetworkResource: &network}, call)
	case bootstrap.ResourceSubnetwork:
		var subnet computepb.Subnetwork
		if protojson.Unmarshal(plan.body, &subnet) != nil {
			return nil, errGoogleNetworkMutation
		}
		api, err := compute.NewSubnetworksRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		return api.Insert(ctx, &computepb.InsertSubnetworkRequest{Project: plan.project, Region: c.region, SubnetworkResource: &subnet}, call)
	case bootstrap.ResourceRouter:
		var router computepb.Router
		if protojson.Unmarshal(plan.body, &router) != nil {
			return nil, errGoogleNetworkMutation
		}
		api, err := compute.NewRoutersRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		return api.Insert(ctx, &computepb.InsertRouterRequest{Project: plan.project, Region: c.region, RouterResource: &router}, call)
	case bootstrap.ResourceFirewall:
		var firewall computepb.Firewall
		if protojson.Unmarshal(plan.body, &firewall) != nil {
			return nil, errGoogleNetworkMutation
		}
		api, err := compute.NewFirewallsRESTClient(ctx, options...)
		if err != nil {
			return nil, err
		}
		*closers = append(*closers, api.Close)
		return api.Insert(ctx, &computepb.InsertFirewallRequest{Project: plan.project, FirewallResource: &firewall}, call)
	}
	return nil, errGoogleNetworkMutation
}

// googleNetworkCreated reads the created resource by name with the command's
// creation projection, preserving the raw bytes for the existing parser.
func googleNetworkCreated(ctx context.Context, options []option.ClientOption, plan googleNetworkPlan, call gax.CallOption, transport *googleNetworkMutationHTTP) ([]byte, error) {
	c := plan.expected.command
	name := plan.expected.resource.Name
	var err error
	switch plan.expected.resource.Kind {
	case bootstrap.ResourceNetwork:
		api, e := compute.NewNetworksRESTClient(ctx, options...)
		if e != nil {
			return nil, e
		}
		defer func() { _ = api.Close() }()
		_, err = api.Get(ctx, &computepb.GetNetworkRequest{Project: plan.project, Network: name}, call)
	case bootstrap.ResourceSubnetwork:
		api, e := compute.NewSubnetworksRESTClient(ctx, options...)
		if e != nil {
			return nil, e
		}
		defer func() { _ = api.Close() }()
		_, err = api.Get(ctx, &computepb.GetSubnetworkRequest{Project: plan.project, Region: c.region, Subnetwork: name}, call)
	case bootstrap.ResourceRouter:
		api, e := compute.NewRoutersRESTClient(ctx, options...)
		if e != nil {
			return nil, e
		}
		defer func() { _ = api.Close() }()
		_, err = api.Get(ctx, &computepb.GetRouterRequest{Project: plan.project, Region: c.region, Router: name}, call)
	case bootstrap.ResourceFirewall:
		api, e := compute.NewFirewallsRESTClient(ctx, options...)
		if e != nil {
			return nil, e
		}
		defer func() { _ = api.Close() }()
		_, err = api.Get(ctx, &computepb.GetFirewallRequest{Project: plan.project, Firewall: name}, call)
	default:
		return nil, errGoogleNetworkMutation
	}
	raw := transport.createdBytes()
	if err != nil && len(raw) == 0 {
		return nil, errGoogleNetworkMutation
	}
	if len(raw) == 0 {
		return nil, errGoogleNetworkMutation
	}
	return raw, nil
}

// googleNetworkMutationHTTP admits exactly the plan's request sequence.
type googleNetworkMutationHTTP struct {
	base      http.RoundTripper
	plan      googleNetworkPlan
	mu        sync.Mutex
	routerRaw []byte // NAT: the router as read before the patch
	mutated   bool
	operation string // operation path returned by the mutation
	done      bool
	created   []byte
	read      bool
}

func (t *googleNetworkMutationHTTP) createdBytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.created)
}

func (t *googleNetworkMutationHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || (req.Host != "" && req.Host != req.URL.Host) || req.URL.EscapedPath() != req.URL.Path || req.Header.Get("If-Match") != "" || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil {
		return nil, errGoogleNetworkMutation
	}
	path, plan := req.URL.Path, t.plan
	noBody := req.Body == nil || req.Body == http.NoBody
	switch {
	case plan.mode == googleNetworkNAT && !t.mutated && t.routerRaw == nil && req.Method == http.MethodGet && path == plan.routerPath && req.URL.RawQuery == "" && noBody:
		raw, res, err := t.exchange(req, nil)
		if err != nil {
			return nil, err
		}
		t.routerRaw = raw
		return res, nil
	case !t.mutated && req.Method == plan.mutationMethod && path == plan.mutationPath && req.URL.RawQuery == "" && (plan.mode != googleNetworkNAT || t.routerRaw != nil):
		sent, err := t.mutationBody(req)
		if err != nil {
			return nil, err
		}
		t.mutated = true
		raw, res, err := t.exchange(req, sent)
		if err != nil {
			return nil, err
		}
		var op struct {
			Name     string `json:"name"`
			TargetID string `json:"targetId"`
		}
		if json.Unmarshal(raw, &op) != nil || !networkOpIDPattern.MatchString(op.Name) || strings.ContainsAny(op.Name, "/?#") || (plan.mode == googleNetworkDelete && op.TargetID != plan.incarnationID) || (plan.mode == googleNetworkNAT && op.TargetID != plan.incarnationID) {
			_ = res.Body.Close()
			return nil, errGoogleNetworkMutation
		}
		t.operation = plan.operationScope + op.Name
		return res, nil
	case t.mutated && !t.read && req.Method == http.MethodGet && path == t.operation && req.URL.RawQuery == "" && noBody:
		raw, res, err := t.exchange(req, nil)
		if err != nil {
			return nil, err
		}
		var op struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(raw, &op) == nil && op.Status == "DONE" {
			t.done = true
		}
		return res, nil
	case plan.mode == googleNetworkInsert && t.done && !t.read && req.Method == http.MethodGet && path == plan.resourcePath && req.URL.RawQuery == "" && noBody:
		t.read = true
		projected := req.Clone(req.Context())
		projected.URL.RawQuery = url.Values{"fields": {googleNetworkCreationProjection}}.Encode()
		raw, res, err := t.exchange(projected, nil)
		if err != nil {
			return nil, err
		}
		t.created = raw
		return res, nil
	}
	return nil, errGoogleNetworkMutation
}

// mutationBody checks the generated body against the command's body. For a
// NAT patch the router must be sent back exactly as read except for the one
// appended NAT, as the pinned command did; a field the generated decoder
// dropped would be erased by the patch, so it refuses instead.
func (t *googleNetworkMutationHTTP) mutationBody(req *http.Request) ([]byte, error) {
	if t.plan.mode == googleNetworkDelete {
		if req.Body != nil && req.Body != http.NoBody {
			return nil, errGoogleNetworkMutation
		}
		return nil, nil
	}
	if req.Body == nil || req.Body == http.NoBody {
		return nil, errGoogleNetworkMutation
	}
	sent, err := io.ReadAll(io.LimitReader(req.Body, readStdoutLimit+1))
	_ = req.Body.Close()
	if err != nil || len(sent) > readStdoutLimit {
		return nil, errGoogleNetworkMutation
	}
	if t.plan.mode == googleNetworkInsert {
		if !sameIAMWriteJSON(sent, t.plan.body) {
			return nil, errGoogleNetworkMutation
		}
		return sent, nil
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(t.routerRaw, &before) != nil || json.Unmarshal(sent, &after) != nil {
		return nil, errGoogleNetworkMutation
	}
	var natsBefore, natsAfter []json.RawMessage
	if raw, ok := before["nats"]; ok && json.Unmarshal(raw, &natsBefore) != nil {
		return nil, errGoogleNetworkMutation
	}
	if json.Unmarshal(after["nats"], &natsAfter) != nil || len(natsAfter) != len(natsBefore)+1 {
		return nil, errGoogleNetworkMutation
	}
	for i := range natsBefore {
		if !sameIAMWriteJSON(natsBefore[i], natsAfter[i]) {
			return nil, errGoogleNetworkMutation
		}
	}
	wantNAT, _ := json.Marshal(map[string]string{"name": t.plan.expected.resource.Name, "sourceSubnetworkIpRangesToNat": "ALL_SUBNETWORKS_ALL_IP_RANGES", "natIpAllocateOption": "AUTO_ONLY"})
	if !sameIAMWriteJSON(natsAfter[len(natsAfter)-1], wantNAT) {
		return nil, errGoogleNetworkMutation
	}
	for key, value := range before {
		if key != "nats" && key != "kind" && !sameIAMWriteJSON(value, after[key]) {
			return nil, errGoogleNetworkMutation
		}
	}
	for key := range after {
		if _, ok := before[key]; !ok && key != "nats" {
			return nil, errGoogleNetworkMutation
		}
	}
	return sent, nil
}

// exchange sends one admitted request and returns its complete 200 body.
func (t *googleNetworkMutationHTTP) exchange(req *http.Request, body []byte) ([]byte, *http.Response, error) {
	if body != nil {
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = nil
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, nil, errGoogleNetworkMutation
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || len(raw) > readStdoutLimit || res.StatusCode != http.StatusOK || req.Context().Err() != nil || !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		return nil, nil, errGoogleNetworkMutation
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, res, nil
}
