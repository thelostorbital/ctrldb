// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"log/slog"
	"net/http"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// reviewedBucketInsertFields is the closed response projection the legacy
// program requested; the verification parsers accept exactly these fields.
const reviewedBucketInsertFields = "name,projectNumber,generation,metageneration,timeCreated,updated,location,locationType,storageClass,etag,iamConfiguration,versioning,softDeletePolicy,lifecycle,retentionPolicy,defaultEventBasedHold,hierarchicalNamespace,autoclass,billing,encryption,objectRetention,softDeleteTime,hardDeleteTime,labels"

// insertReviewedBucket dispatches the reviewed control or audit bucket insert
// once (object retention explicitly off, no retry). Every reviewed field,
// including a zero soft-delete duration, is sent explicitly.
func (r *googleIdentityReader) insertReviewedBucket(ctx context.Context, target sdkControlBucketInsertTarget, softDeleteSeconds, schema string) ([]byte, error) {
	var bucket storage.Bucket
	if !target.validSoftDelete(softDeleteSeconds) || decodeReviewedBody(target.Body, &bucket) != nil {
		return nil, errGoogleComputeDelete
	}
	ctx = withReviewedBody(ctx, "", target.Body)
	return r.singleDispatchWrite(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		http.MethodPost, "storage.googleapis.com", "/storage/v1/b", schema, "control",
		func(hc *http.Client, logger *slog.Logger) error {
			api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Buckets.Insert(target.Project, &bucket).EnableObjectRetention(false).Fields(googleapi.Field(reviewedBucketInsertFields)).Context(ctx).Do()
			return err
		})
}
