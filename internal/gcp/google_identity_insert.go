// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"log/slog"
	"net/http"

	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

// insertIdentity dispatches the reviewed keyless service-account create once
// (no retry). The raw service account feeds the unchanged closed parser.
func (r *googleIdentityReader) insertIdentity(ctx context.Context, target sdkIdentityInsertTarget) ([]byte, error) {
	var request iam.CreateServiceAccountRequest
	if !target.valid() || decodeReviewedBody(target.Body, &request) != nil {
		return nil, errGoogleComputeDelete
	}
	ctx = withReviewedBody(ctx, "", target.Body)
	return r.singleDispatchWrite(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		http.MethodPost, "iam.googleapis.com", "/v1/projects/"+target.Project+"/serviceAccounts", "IdentityInsertFailureV1", "identity",
		func(hc *http.Client, logger *slog.Logger) error {
			api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.ServiceAccounts.Create("projects/"+target.Project, &request).Context(ctx).Do()
			return err
		})
}
