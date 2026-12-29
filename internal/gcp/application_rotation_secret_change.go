// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

var errApplicationSecretDisable = errors.New("application secret disable refused or outcome unknown; preserve records and investigate; do not retry")
var applicationSecretProfilePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}[a-z0-9]$`)

// Transport input only. Approval, current ownership, native retirement and
// fresh permission/state evidence belong to the controller journal boundary.
// The provider enforces the exact version etag; no alias or unconditional
// disable is supported. This transport cannot access, enable or destroy data.
type sdkApplicationSecretDisableTarget struct {
	Account       string    `json:"account"`
	Project       string    `json:"project"`
	ProjectNumber string    `json:"projectNumber"`
	Environment   string    `json:"environment"`
	Profile       string    `json:"profile"`
	Version       string    `json:"version"`
	Etag          string    `json:"etag"`
	CreatedAt     time.Time `json:"createdAt"`
}

func applicationVersionETagValid(etag string) bool {
	if len(etag) < 3 || len(etag) > 256 || etag[0] != '"' || etag[len(etag)-1] != '"' {
		return false
	}
	for _, r := range etag[1 : len(etag)-1] {
		if r < 33 || r > 126 || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

func (t sdkApplicationSecretDisableTarget) valid() bool {
	if !iamHumanAccountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !iamUniqueIDPattern.MatchString(t.ProjectNumber) || !iamEnvironmentPattern.MatchString(t.Environment) || !applicationSecretProfilePattern.MatchString(t.Profile) || !applicationVersionETagValid(t.Etag) || !iamValidUTC(t.CreatedAt) {
		return false
	}
	parent := "projects/" + t.Project + "/secrets/ctrldb-" + t.Environment + "-app-" + t.Profile
	_, canonical, ok := escrowVersionIdentity(t.Version, parent, t.ProjectNumber)
	return ok && canonical == t.Version && !strings.Contains(t.Version, "//")
}

// disableApplicationSecretVersion dispatches one etag-conditioned Secret
// Manager versions.disable through the official Go client, once and without
// retry. The reviewed request body pins the exact etag. A successful call
// returns the provider's SecretVersion response; any failure returns the
// redacted failure category bytes for the journal and an error, and the
// caller must treat the outcome as unknown. Like the program it replaces, the
// dispatch invalidates every reusable provider read.
func (c *ReadClient) disableApplicationSecretVersion(ctx context.Context, target sdkApplicationSecretDisableTarget) ([]byte, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.valid() {
		return nil, errApplicationSecretDisable
	}
	body, err := json.Marshal(struct {
		Etag string `json:"etag"`
	}{target.Etag})
	if err != nil {
		return nil, errApplicationSecretDisable
	}
	ctx = withReviewedBody(ctx, "", body)
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber}
	raw, err := c.googleIdentity.singleDispatchWrite(ctx, identity, http.MethodPost, "secretmanager.googleapis.com", "/v1/"+target.Version+":disable", "ApplicationSecretDisableFailureV1", "all", func(hc *http.Client, logger *slog.Logger) error {
		api, err := secretmanager.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com/"), option.WithLogger(logger))
		if err != nil {
			return err
		}
		_, err = api.Projects.Secrets.Versions.Disable(target.Version, &secretmanager.DisableSecretVersionRequest{Etag: target.Etag}).Context(ctx).Do()
		return err
	})
	if err != nil || ctx.Err() != nil {
		return raw, errApplicationSecretDisable
	}
	return raw, nil
}
