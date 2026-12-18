// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	crmv1 "google.golang.org/api/cloudresourcemanager/v1"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

// insertHostAccess dispatches one host access mutation (the host read or
// metrics custom role, or the project policy carrying its binding) once, with
// no retry, exactly as the legacy program addressed it. The binding replaces
// bindings, etag and version under the observed etag. A failure returns the
// legacy HostAccessMutationFailureV1 record (category, status, phase).
func (r *googleIdentityReader) insertHostAccess(ctx context.Context, target sdkHostAccessTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errHostAccess
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	const schema = "HostAccessMutationFailureV1"
	var raw []byte
	var err error
	switch target.Kind {
	case "host-read-role", "host-metrics-role":
		var request iam.CreateRoleRequest
		if decodeReviewedBody(target.Body, &request) != nil {
			return nil, errHostAccess
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		raw, err = r.singleDispatchWrite(ctx, identity, http.MethodPost, "iam.googleapis.com", "/v1/projects/"+target.Project+"/roles", schema, "iam", func(hc *http.Client, logger *slog.Logger) error {
			api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.Roles.Create("projects/"+target.Project, &request).Context(ctx).Do()
			return err
		})
	default:
		var policy crmv1.Policy
		if decodeReviewedBody(target.Body, &policy) != nil {
			return nil, errHostAccess
		}
		ctx = withReviewedBody(ctx, "policy", target.Body)
		raw, err = r.singleDispatchWrite(ctx, identity, http.MethodPost, "cloudresourcemanager.googleapis.com", "/v1/projects/"+target.Project+":setIamPolicy", schema, "iam", func(hc *http.Client, logger *slog.Logger) error {
			api, err := crmv1.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.SetIamPolicy(target.Project, &crmv1.SetIamPolicyRequest{Policy: &policy, UpdateMask: "bindings,etag,version"}).Context(ctx).Do()
			return err
		})
	}
	if err == nil {
		return raw, nil
	}
	// Keep the legacy record shape: the failing phase is the dispatch, or the
	// credential context when the selected identity could not be confirmed.
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil || record == nil {
		return raw, errHostAccess
	}
	record["phase"] = "dispatch"
	if record["category"] == "credentials" {
		record["phase"] = "credential-context"
	}
	raw, _ = json.Marshal(record)
	return raw, errHostAccess
}
