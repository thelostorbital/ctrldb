// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

// insertEscrow dispatches one escrow or application-access mutation (the
// writer role, an empty secret, or a secret's complete direct policy) once,
// with no retry, exactly as the legacy program addressed it. The raw provider
// response feeds the unchanged verification.
func (r *googleIdentityReader) insertEscrow(ctx context.Context, target sdkEscrowTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	const schema = "EscrowMutationFailureV1"
	secrets := func(path string, call func(*secretmanager.Service) error) ([]byte, error) {
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "secretmanager.googleapis.com", path, schema, "escrow", func(hc *http.Client, logger *slog.Logger) error {
			api, err := secretmanager.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
	}
	switch {
	case target.Kind == "escrow-writer":
		var request iam.CreateRoleRequest
		if decodeReviewedBody(target.Body, &request) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "iam.googleapis.com", "/v1/projects/"+target.Project+"/roles", schema, "escrow", func(hc *http.Client, logger *slog.Logger) error {
			api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.Roles.Create("projects/"+target.Project, &request).Context(ctx).Do()
			return err
		})
	case strings.HasSuffix(target.Kind, "-binding"):
		// The secret's complete direct policy, replacing only bindings and etag.
		var policy secretmanager.Policy
		if decodeReviewedBody(target.Body, &policy) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "policy", target.Body)
		return secrets("/v1/"+target.Secret+":setIamPolicy", func(api *secretmanager.Service) error {
			_, err := api.Projects.Secrets.SetIamPolicy(target.Secret, &secretmanager.SetIamPolicyRequest{Policy: &policy, UpdateMask: "bindings,etag"}).Context(ctx).Do()
			return err
		})
	default:
		var body struct {
			SecretID string          `json:"secretId"`
			Secret   json.RawMessage `json:"secret"`
		}
		var secret secretmanager.Secret
		if json.Unmarshal(target.Body, &body) != nil || !escrowSecretIDPattern.MatchString(body.SecretID) || decodeReviewedBody(body.Secret, &secret) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", body.Secret)
		return secrets("/v1/projects/"+target.Project+"/secrets", func(api *secretmanager.Service) error {
			_, err := api.Projects.Secrets.Create("projects/"+target.Project, &secret).SecretId(body.SecretID).Context(ctx).Do()
			return err
		})
	}
}
