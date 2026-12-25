// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/googleapi"
	iamv2 "google.golang.org/api/iam/v2"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// backupBucketInsertFields is the closed projection the legacy program
// requested for protected backup buckets (no labels).
const backupBucketInsertFields = "name,projectNumber,generation,metageneration,timeCreated,updated,location,locationType,storageClass,etag,iamConfiguration,versioning,softDeletePolicy,lifecycle,retentionPolicy,defaultEventBasedHold,hierarchicalNamespace,autoclass,billing,encryption,objectRetention,softDeleteTime,hardDeleteTime"

// insertBackupStorage dispatches one protected backup storage mutation (tag
// key, tag value, regional tag binding, bucket, bucket IAM policy or deny
// policy) once, with no retry, exactly as the legacy program addressed it.
// The raw provider response feeds the unchanged verification.
func (r *googleIdentityReader) insertBackupStorage(ctx context.Context, target sdkBackupStorageTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	const schema = "BackupStorageFailureV1"
	if backupIAMEffect(target.Kind) {
		noteProviderMutation("iam")
	}
	crmCall := func(host, path string, call func(*crm.Service) error) ([]byte, error) {
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, host, path, schema, "backup", func(hc *http.Client, logger *slog.Logger) error {
			api, err := crm.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://"+host+"/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
	}
	storageCall := func(method, path string, call func(*storage.Service) error) ([]byte, error) {
		return r.singleDispatchWrite(ctx, identity, method, "storage.googleapis.com", path, schema, "backup", func(hc *http.Client, logger *slog.Logger) error {
			api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
	}
	switch target.Kind {
	case "backup-tag-key":
		var key crm.TagKey
		if decodeReviewedBody(target.Body, &key) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return crmCall("cloudresourcemanager.googleapis.com", "/v3/tagKeys", func(api *crm.Service) error {
			_, err := api.TagKeys.Create(&key).Context(ctx).Do()
			return err
		})
	case "backup-tag-home", "backup-tag-dr":
		var value crm.TagValue
		if decodeReviewedBody(target.Body, &value) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return crmCall("cloudresourcemanager.googleapis.com", "/v3/tagValues", func(api *crm.Service) error {
			_, err := api.TagValues.Create(&value).Context(ctx).Do()
			return err
		})
	case "backup-tag-binding", "dr-backup-tag-binding":
		var binding crm.TagBinding
		// Regional resources require the location-specific Tags endpoint
		// (host names are case-insensitive; the region may arrive upper-case).
		region := strings.ToLower(target.Location)
		if !runRegionPattern.MatchString(region) || decodeReviewedBody(target.Body, &binding) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return crmCall(region+"-cloudresourcemanager.googleapis.com", "/v3/tagBindings", func(api *crm.Service) error {
			_, err := api.TagBindings.Create(&binding).Context(ctx).Do()
			return err
		})
	case "backup", "dr-backup":
		var bucket storage.Bucket
		if decodeReviewedBody(target.Body, &bucket) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return storageCall(http.MethodPost, "/storage/v1/b", func(api *storage.Service) error {
			_, err := api.Buckets.Insert(target.Project, &bucket).EnableObjectRetention(false).Fields(googleapi.Field(backupBucketInsertFields)).Context(ctx).Do()
			return err
		})
	case "backup-iam", "dr-backup-iam":
		var policy storage.Policy
		if decodeReviewedBody(target.Body, &policy) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		return storageCall(http.MethodPut, "/storage/v1/b/"+target.Bucket+"/iam", func(api *storage.Service) error {
			_, err := api.Buckets.SetIamPolicy(target.Bucket, &policy).Context(ctx).Do()
			return err
		})
	case "backup-deny", "dr-backup-deny":
		var policy iamv2.GoogleIamV2Policy
		if decodeReviewedBody(target.Body, &policy) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		// The attachment point stays percent-encoded inside the path, as the
		// legacy client sent it (%2F travels as %252F).
		path := "/v2/" + strings.ReplaceAll(target.Parent, "%", "%25")
		return r.singleDispatchWrite(ctx, identity, http.MethodPost, "iam.googleapis.com", path, schema, "backup", func(hc *http.Client, logger *slog.Logger) error {
			api, err := iamv2.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Policies.CreatePolicy(target.Parent, &policy).PolicyId(target.PolicyID).Context(ctx).Do()
			return err
		})
	}
	return nil, errGoogleComputeDelete
}
