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
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	serviceusage "google.golang.org/api/serviceusage/v1"
)

// googleSingleDispatchHTTP admits exactly one request of the expected method
// and path on one host and keeps the successful response body unchanged.
type googleSingleDispatchHTTP struct {
	base         http.RoundTripper
	method, host string
	path         string
	// mutation is the dependency-check kind this write invalidates (the label
	// the legacy process transport noted); empty for reads.
	mutation string
	// decoded compares the unescaped path (object names travel escaped).
	decoded bool
	used    atomic.Bool
	raw     []byte
}

// Service Usage answers with each service's full configuration (about 2.8 MB
// for the nine deployment services, Compute alone 1.3 MB; live attempt 102),
// far over the 64 KiB response bound. Ask only for the fields that are read.
const (
	serviceStatesProjection    googleapi.Field = "services(name,state)"
	serviceOperationProjection googleapi.Field = "name,done,error"
)

func (t *googleSingleDispatchHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google single-dispatch transport rejected")
	if req == nil || req.URL == nil || req.Method != t.method || req.URL.Scheme != "https" || req.URL.Host != t.host || req.URL.User != nil || req.URL.Fragment != "" ||
		(!t.decoded && req.URL.EscapedPath() != t.path) || (t.decoded && req.URL.Path != t.path) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, invalid
	}
	if err := applyReviewedBody(req); err != nil {
		return nil, invalid
	}
	if t.mutation != "" {
		noteProviderMutation(t.mutation)
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, 64<<10+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || len(raw) > 64<<10 {
		return nil, invalid
	}
	if res.StatusCode == http.StatusOK {
		t.raw = bytes.Clone(raw)
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// serviceUsageAPI builds a Service Usage client whose only transport is the
// given single-dispatch guard, after confirming the selected identity.
func (r *googleIdentityReader) serviceUsageAPI(ctx context.Context, identity googleIdentityTarget, transport *googleSingleDispatchHTTP) (*serviceusage.Service, error) {
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, err
	}
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport.base = r.base
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, err
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	return serviceusage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://serviceusage.googleapis.com/"), option.WithLogger(logger))
}

// serviceUsageObservation reproduces the legacy ServiceUsageV1 record exactly:
// the target's fields, the schema, and either the service states or the
// operation outcome, as compact JSON with sorted keys.
func (r *googleIdentityReader) serviceUsageObservation(ctx context.Context, target serviceUsageReadTarget) ([]byte, error) {
	if (target.Services == nil) == (target.Operation == "") || !accountPattern.MatchString(target.Account) || !runProjectPattern.MatchString(target.Project) || !iamUniqueIDPattern.MatchString(target.ProjectNumber) {
		return nil, errDeploymentServices
	}
	encoded, err := json.Marshal(target)
	var result map[string]any
	if err != nil || json.Unmarshal(encoded, &result) != nil {
		return nil, errDeploymentServices
	}
	result["schema"] = "ServiceUsageV1"
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber}
	parent := "projects/" + target.ProjectNumber
	defer r.closeIdle()
	if target.Services != nil {
		if !validServiceList(target.Services) {
			return nil, errDeploymentServices
		}
		transport := &googleSingleDispatchHTTP{method: http.MethodGet, host: "serviceusage.googleapis.com", path: "/v1/" + parent + "/services:batchGet"}
		api, err := r.serviceUsageAPI(ctx, identity, transport)
		if err != nil {
			return nil, errDeploymentServices
		}
		names := make([]string, len(target.Services))
		for i, s := range target.Services {
			names[i] = parent + "/services/" + s
		}
		if _, err := api.Services.BatchGet(parent).Names(names...).Fields(serviceStatesProjection).Context(ctx).Do(); err != nil || len(transport.raw) == 0 {
			return nil, errDeploymentServices
		}
		var wire struct {
			Services []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			} `json:"services"`
		}
		if decodeVersionJSON(transport.raw, &wire) != nil {
			return nil, errDeploymentServices
		}
		states := map[string]string{}
		for _, item := range wire.Services {
			service := item.Name[strings.LastIndex(item.Name, "/")+1:]
			if item.Name != parent+"/services/"+service || !slices.Contains(target.Services, service) || states[service] != "" || (item.State != "ENABLED" && item.State != "DISABLED") {
				return nil, errDeploymentServices
			}
			states[service] = item.State
		}
		if len(states) != len(target.Services) {
			return nil, errDeploymentServices
		}
		result["states"] = states
	} else {
		if !serviceOperationPattern.MatchString(target.Operation) {
			return nil, errDeploymentServices
		}
		transport := &googleSingleDispatchHTTP{method: http.MethodGet, host: "serviceusage.googleapis.com", path: "/v1/" + target.Operation}
		api, err := r.serviceUsageAPI(ctx, identity, transport)
		if err != nil {
			return nil, errDeploymentServices
		}
		if _, err := api.Operations.Get(target.Operation).Fields(serviceOperationProjection).Context(ctx).Do(); err != nil || len(transport.raw) == 0 {
			return nil, errDeploymentServices
		}
		var op map[string]json.RawMessage
		var name string
		if decodeVersionJSON(transport.raw, &op) != nil || json.Unmarshal(op["name"], &name) != nil || name != target.Operation {
			return nil, errDeploymentServices
		}
		done := false
		if raw, ok := op["done"]; ok && json.Unmarshal(raw, &done) != nil {
			return nil, errDeploymentServices
		}
		_, failed := op["error"]
		result["done"], result["failed"] = done, failed
	}
	return json.Marshal(result)
}

// enableServices dispatches one reviewed batch enable and returns the raw
// operation. There is no retry; the caller journals intent and response.
func (r *googleIdentityReader) enableServices(ctx context.Context, target serviceUsageEnableTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errDeploymentServices
	}
	parent := "projects/" + target.ProjectNumber
	transport := &googleSingleDispatchHTTP{method: http.MethodPost, host: "serviceusage.googleapis.com", path: "/v1/" + parent + "/services:batchEnable", mutation: "services"}
	defer r.closeIdle()
	api, err := r.serviceUsageAPI(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber}, transport)
	if err != nil {
		return nil, errDeploymentServices
	}
	_, err = api.Services.BatchEnable(parent, &serviceusage.BatchEnableServicesRequest{ServiceIds: slices.Clone(target.Services)}).Fields(serviceOperationProjection).Context(ctx).Do()
	if err != nil || len(transport.raw) == 0 {
		return bytes.Clone(transport.raw), errDeploymentServices
	}
	return bytes.Clone(transport.raw), nil
}
