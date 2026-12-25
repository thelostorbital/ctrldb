// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"log/slog"
	"net/http"

	monitoring "google.golang.org/api/monitoring/v3"
	"google.golang.org/api/option"
)

// insertMonitoring dispatches one reviewed email channel, host metric
// descriptor or alert policy create once (no retry). The descriptor body is
// the reviewed descriptor itself; its parent travels only in the path, as the
// legacy program sent it. The raw provider response feeds the unchanged
// containment check and readback.
func (r *googleIdentityReader) insertMonitoring(ctx context.Context, target sdkMonitoringInsertTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	parent := "projects/" + target.Project
	var collection string
	var call func(*monitoring.Service) error
	switch target.Kind {
	case "alert-channel":
		var channel monitoring.NotificationChannel
		if decodeReviewedBody(target.Body, &channel) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		collection = "notificationChannels"
		call = func(api *monitoring.Service) error {
			_, err := api.Projects.NotificationChannels.Create(parent, &channel).Context(ctx).Do()
			return err
		}
	case "metric-descriptor":
		var descriptor monitoring.MetricDescriptor
		if decodeReviewedBody(target.Body, &descriptor) != nil || descriptor.Name != "" {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		collection = "metricDescriptors"
		call = func(api *monitoring.Service) error {
			_, err := api.Projects.MetricDescriptors.Create(parent, &descriptor).Context(ctx).Do()
			return err
		}
	case "alert-policy":
		var policy monitoring.AlertPolicy
		if decodeReviewedBody(target.Body, &policy) != nil {
			return nil, errGoogleComputeDelete
		}
		ctx = withReviewedBody(ctx, "", target.Body)
		collection = "alertPolicies"
		call = func(api *monitoring.Service) error {
			_, err := api.Projects.AlertPolicies.Create(parent, &policy).Context(ctx).Do()
			return err
		}
	default:
		return nil, errGoogleComputeDelete
	}
	return r.singleDispatchWrite(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		http.MethodPost, "monitoring.googleapis.com", "/v3/"+parent+"/"+collection, "MonitoringMutationFailureV1", "monitoring",
		func(hc *http.Client, logger *slog.Logger) error {
			api, err := monitoring.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://monitoring.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
}
