// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
	storagetransfer "google.golang.org/api/storagetransfer/v1"
)

// drTransferMaxObjects is the program's object listing limit.
const drTransferMaxObjects = 20000

// drTransferRead is the legacy StorageTransferReadV1 observation through the
// official clients behind a guard for the one request path: the transfer
// agent, the transfer identity's allow policy, the DR job (absent only on an
// explicit 404), a transfer operation, or the complete object listing under a
// prefix.
func (r *googleIdentityReader) drTransferRead(ctx context.Context, t drTransferReadTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errDeploymentDRTransfer }
	if !t.valid() {
		return fail()
	}
	identity := googleIdentityTarget{t.Account, t.Project, t.ProjectNumber}
	envelope := map[string]any{}
	if raw, err := json.Marshal(t); err != nil || json.Unmarshal(raw, &envelope) != nil {
		return fail()
	}
	envelope["schema"] = "StorageTransferReadV1"
	guarded := func(host, method, path string, call func(*http.Client, *slog.Logger) error) (map[string]any, int, error) {
		transport := &googleMonitoringReadHTTP{base: r.base, host: host, method: method, path: path}
		hc, logger, err := r.readGuardClient(ctx, identity, transport)
		if err != nil {
			return nil, 0, err
		}
		defer r.closeIdle()
		err = call(hc, logger)
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) {
			return nil, apiErr.Code, err
		}
		var value map[string]any
		if err != nil || transport.raw == nil || monitoringJSON(transport.raw, &value) != nil || value == nil {
			return nil, 0, errDeploymentDRTransfer
		}
		return value, http.StatusOK, nil
	}
	transfer := func(path string, call func(*storagetransfer.Service) error) (map[string]any, int, error) {
		return guarded("storagetransfer.googleapis.com", http.MethodGet, path, func(hc *http.Client, logger *slog.Logger) error {
			api, err := storagetransfer.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storagetransfer.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
	}
	switch t.Kind {
	case "agent":
		reply, _, err := transfer("/v1/googleServiceAccounts/"+t.Project, func(api *storagetransfer.Service) error {
			_, err := api.GoogleServiceAccounts.Get(t.Project).Context(ctx).Do()
			return err
		})
		if err != nil || !onlyKeys(reply, "accountEmail", "subjectId") {
			return fail()
		}
		envelope["agent"] = reply
	case "job":
		reply, code, err := transfer("/v1/"+t.Name, func(api *storagetransfer.Service) error {
			_, err := api.TransferJobs.Get(t.Name, t.Project).Context(ctx).Do()
			return err
		})
		// Only an explicit 404 for this exact name is absence.
		switch {
		case code == http.StatusNotFound:
			envelope["job"] = nil
		case err != nil:
			return fail()
		default:
			envelope["job"] = reply
		}
	case "operation":
		reply, _, err := transfer("/v1/"+t.Name, func(api *storagetransfer.Service) error {
			_, err := api.TransferOperations.Get(t.Name).Context(ctx).Do()
			return err
		})
		if err != nil {
			return fail()
		}
		envelope["operation"] = reply
	case "identity-policy":
		resource := "projects/" + t.Project + "/serviceAccounts/" + t.Name
		reply, _, err := guarded("iam.googleapis.com", http.MethodPost, "/v1/"+resource+":getIamPolicy", func(hc *http.Client, logger *slog.Logger) error {
			api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.ServiceAccounts.GetIamPolicy(resource).OptionsRequestedPolicyVersion(3).Context(ctx).Do()
			return err
		})
		if err != nil {
			return fail()
		}
		envelope["policy"] = reply
	case "objects":
		objects, err := r.drTransferObjects(ctx, identity, t.Name, t.Prefix)
		if err != nil {
			return fail()
		}
		envelope["objects"] = objects
	default:
		return fail()
	}
	raw, err := monitoringEncode(envelope)
	if err != nil || len(raw) > 4<<20 {
		return fail()
	}
	return raw, nil
}

// drTransferObjects lists every object under prefix (1000 per page, no
// repeated token), keeping only name, size, checksum and creation time.
func (r *googleIdentityReader) drTransferObjects(ctx context.Context, identity googleIdentityTarget, bucket, prefix string) ([]map[string]any, error) {
	transport := &googleMonitoringReadHTTP{base: r.base, host: "storage.googleapis.com", path: "/storage/v1/b/" + bucket + "/o"}
	hc, logger, err := r.readGuardClient(ctx, identity, transport)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errDeploymentDRTransfer
	}
	objects := []map[string]any{}
	token, seen := "", map[string]bool{}
	for {
		call := api.Objects.List(bucket).Prefix(prefix).MaxResults(1000)
		if token != "" {
			call = call.PageToken(token)
		}
		var page struct {
			Items         []map[string]any `json:"items"`
			NextPageToken string           `json:"nextPageToken"`
		}
		if _, err := call.Context(ctx).Do(); err != nil || transport.raw == nil || monitoringJSON(transport.raw, &page) != nil {
			return nil, errDeploymentDRTransfer
		}
		for _, item := range page.Items {
			name, _ := item["name"].(string)
			crc, _ := item["crc32c"].(string)
			created, _ := item["timeCreated"].(string)
			size, present := item["size"]
			sizeText, isText := size.(string)
			if number, isNumber := size.(json.Number); isNumber {
				sizeText, isText = number.String(), true
			}
			if !strings.HasPrefix(name, prefix) || crc == "" || !present || !isText || created == "" {
				return nil, errDeploymentDRTransfer
			}
			objects = append(objects, map[string]any{"name": name, "size": sizeText, "crc32c": crc, "created": created})
			if len(objects) > drTransferMaxObjects {
				return nil, errDeploymentDRTransfer
			}
		}
		if page.NextPageToken == "" {
			break
		}
		if seen[page.NextPageToken] || ctx.Err() != nil {
			return nil, errDeploymentDRTransfer
		}
		seen[page.NextPageToken], token = true, page.NextPageToken
	}
	slices.SortStableFunc(objects, func(a, b map[string]any) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
	return objects, nil
}

// drTransferMutation dispatches the reviewed transfer-identity delegation or
// DR job create once (no retry). The raw provider response feeds the
// unchanged checks.
func (r *googleIdentityReader) drTransferMutation(ctx context.Context, t drTransferWriteTarget) ([]byte, error) {
	if !t.valid() {
		return nil, errGoogleComputeDelete
	}
	identity := googleIdentityTarget{Account: t.Account, Project: t.Project}
	const schema = "StorageTransferMutationFailureV1"
	switch t.Kind {
	case "delegation":
		var body struct {
			Policy json.RawMessage `json:"policy"`
		}
		var policy iam.Policy
		if json.Unmarshal(t.Body, &body) != nil || decodeReviewedBody(body.Policy, &policy) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "policy", body.Policy)
		resource := "projects/" + t.Project + "/serviceAccounts/" + t.Name
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "iam.googleapis.com", "/v1/"+resource+":setIamPolicy", schema, "transfer", func(hc *http.Client, logger *slog.Logger) error {
			api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.ServiceAccounts.SetIamPolicy(resource, &iam.SetIamPolicyRequest{Policy: &policy}).Context(ctx).Do()
			return err
		})
	case "job":
		var job storagetransfer.TransferJob
		if decodeReviewedBody(t.Body, &job) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", t.Body)
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "storagetransfer.googleapis.com", "/v1/transferJobs", schema, "transfer", func(hc *http.Client, logger *slog.Logger) error {
			api, err := storagetransfer.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storagetransfer.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.TransferJobs.Create(&job).Context(ctx).Do()
			return err
		})
	case "run":
		var run storagetransfer.RunTransferJobRequest
		if decodeReviewedBody(t.Body, &run) != nil || run.ProjectId != t.Project {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", t.Body)
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "storagetransfer.googleapis.com", "/v1/"+t.Name+":run", schema, "transfer", func(hc *http.Client, logger *slog.Logger) error {
			api, err := storagetransfer.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storagetransfer.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.TransferJobs.Run(t.Name, &run).Context(ctx).Do()
			return err
		})
	}
	return nil, errGoogleComputeDelete
}

// readDRTransfer and mutateDRTransfer choose the official clients under
// explicit ADC and the legacy programs otherwise.
func (c *ReadClient) readDRTransfer(ctx context.Context, request runner.Request, t drTransferReadTarget) ([]byte, error) {
	return c.googleIdentity.drTransferRead(ctx, t)

}

func (c *ReadClient) mutateDRTransfer(ctx context.Context, t drTransferWriteTarget) ([]byte, error) {
	raw, err := c.googleIdentity.drTransferMutation(ctx, t)
	if err != nil {
		return raw, errDeploymentDRTransfer
	}
	return raw, nil

}
