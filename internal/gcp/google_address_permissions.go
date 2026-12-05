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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"google.golang.org/api/option"
	troubleshooter "google.golang.org/api/policytroubleshooter/v3beta"
)

// These are the exact Compute insertion attributes, including the numeric parent.
func addressPermissionProbe(t addressPermissionsTarget, parent bool) IAMProbe {
	project := "projects/" + t.Project
	if parent {
		name := project + "/regions/" + t.Region + "/subnetworks/" + t.SubnetID
		return IAMProbe{Principal: t.Account, Permission: "compute.subnetworks.use", FullResourceName: "//compute.googleapis.com/" + name, ResourceName: name, ResourceService: "compute", ResourceType: "compute.subnetworks"}
	}
	return IAMProbe{Principal: t.Account, Permission: "compute.addresses.createInternal", FullResourceName: "//cloudresourcemanager.googleapis.com/" + project, ResourceName: project + "/regions/" + t.Region + "/addresses/" + t.Name, ResourceService: "compute", ResourceType: "compute.addresses"}
}

// One complete matrix holds the same verified credentials across both rows.
func (r *googleIdentityReader) addressPermissions(ctx context.Context, target addressPermissionsTarget, projectNumber string) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	identity := googleIdentityTarget{target.Account, target.Project, projectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, err
	}
	create, err := r.addressPermissionWithCredentials(ctx, target, false, creds)
	if err != nil {
		return nil, err
	}
	parent, err := r.addressPermissionWithCredentials(ctx, target, true, creds)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Create json.RawMessage `json:"create"`
		Parent json.RawMessage `json:"parent"`
	}{create, parent})
	if err != nil || len(raw) > readStdoutLimit || ctx.Err() != nil {
		return nil, errBackupDeny
	}
	if _, err := parseAddressPermissions(raw, target); err != nil {
		return nil, errBackupDeny
	}
	return raw, nil
}

func (r *googleIdentityReader) addressPermissionWithCredentials(ctx context.Context, target addressPermissionsTarget, parent bool, creds *auth.Credentials) ([]byte, error) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleAddressPermissionHTTP{base: r.base, target: target, parent: parent}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 20 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := troubleshooter.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://policytroubleshooter.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	p := addressPermissionProbe(target, parent)
	request := &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest{AccessTuple: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple{
		Principal: p.Principal, FullResourceName: p.FullResourceName, Permission: p.Permission,
		ConditionContext: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaConditionContext{Resource: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaConditionContextResource{Name: p.ResourceName, Service: p.ResourceService, Type: p.ResourceType}},
	}}
	if sharedTroubleshooterPacer.wait(ctx, target.Project) != nil {
		return nil, errBackupDeny
	}
	result, err := api.Iam.Troubleshoot(request).Fields(googleContextIAMProjection).Context(ctx).Do()
	if err != nil || ctx.Err() != nil || result == nil || len(transport.canonical) == 0 {
		return nil, errBackupDeny
	}
	return transport.canonical, nil
}

type googleAddressPermissionHTTP struct {
	base      http.RoundTripper
	target    addressPermissionsTarget
	parent    bool
	canonical []byte
}

func (t *googleAddressPermissionHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google contextual IAM transport rejected")
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "policytroubleshooter.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3beta/iam:troubleshoot" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil || !t.target.valid() {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["fields"]) != 1 || q.Get("fields") != googleContextIAMProjection || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, readStdoutLimit+1))
	closeErr := req.Body.Close()
	var input struct {
		Tuple googleContextIAMTuple `json:"accessTuple"`
	}
	if err != nil || closeErr != nil || len(body) > readStdoutLimit || decodeVersionJSON(body, &input) != nil || !backupAuditExactJSON(body, "accessTuple principal fullResourceName permission conditionContext resource name service type") {
		return nil, invalid
	}
	p := addressPermissionProbe(t.target, t.parent)
	if input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	response, err := t.base.RoundTrip(forwarded)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var wire struct {
			Tuple   googleContextIAMTuple `json:"accessTuple"`
			Overall string                `json:"overallAccessState"`
			Allow   struct {
				State string `json:"allowAccessState"`
			} `json:"allowPolicyExplanation"`
			Deny struct {
				State string `json:"denyAccessState"`
			} `json:"denyPolicyExplanation"`
			PAB struct {
				State string `json:"principalAccessBoundaryAccessState"`
			} `json:"pabPolicyExplanation"`
		}
		if decodeVersionJSON(raw, &wire) != nil || !backupAuditExactJSON(raw, "accessTuple principal fullResourceName permission conditionContext resource name service type overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
			return nil, invalid
		}
		var result diskLabelIAMWire
		result.Context = wire.Tuple.Context
		result.Decision = projectIAMDecision{Overall: wire.Overall, Allow: wire.Allow.State, Deny: wire.Deny.State, Boundary: wire.PAB.State}
		result.Decision.Tuple.Principal = wire.Tuple.Principal
		result.Decision.Tuple.Resource = wire.Tuple.Resource
		result.Decision.Tuple.Permission = wire.Tuple.Permission
		canonical, err := json.Marshal(result)
		if err != nil {
			return nil, invalid
		}
		resource := result.Context.Resource
		if resource.Name != p.ResourceName || resource.Service != p.ResourceService || resource.Type != p.ResourceType {
			return nil, invalid
		}
		decision, err := json.Marshal(result.Decision)
		if err != nil {
			return nil, invalid
		}
		if _, err = parseIAMDecision(decision, p.Principal, p.FullResourceName, p.Permission); err != nil {
			return nil, invalid
		}
		t.canonical = canonical
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
