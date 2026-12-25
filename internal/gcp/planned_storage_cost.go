// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// PlannedStorageCost binds a Standard capacity/operation subtotal to one saved
// bucket profile. Quantities are explicit assumptions, not observed protection,
// automatic retention enforcement, or permission to create/delete a bucket.
type PlannedStorageCost struct {
	planHash   string
	bucketID   string
	usage      pricing.RegionalStandardStorageUsage
	cost       RegionalStandardStorageCost
	validUntil time.Time
	document   []byte
}

func (value PlannedStorageCost) JSON() []byte { return bytes.Clone(value.document) }
func (value PlannedStorageCost) FreshFor(plan provision.Plan, bucketID string, usage pricing.RegionalStandardStorageUsage, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && len(value.document) > 0 && review.DocumentSHA256 == value.planHash && bucketID == value.bucketID && usage == value.usage && at.Before(value.validUntil) && value.cost.FreshAt(at)
}
func (value PlannedStorageCost) Micros(plan provision.Plan, bucketID string, usage pricing.RegionalStandardStorageUsage, at time.Time) (int64, error) {
	if !value.FreshFor(plan, bucketID, usage, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return value.cost.Micros(at)
}
func plannedStorageProfile(plan provision.Plan, bucketID string, at time.Time) (provision.BucketStorageProfile, error) {
	profiles, err := plan.StorageProfiles(at)
	if err != nil {
		return provision.BucketStorageProfile{}, catalogReadError(ReadFailureInvalid)
	}
	var found provision.BucketStorageProfile
	for _, p := range profiles {
		if p.ResourceID == bucketID {
			if found.ResourceID != "" {
				return provision.BucketStorageProfile{}, catalogReadError(ReadFailureSchema)
			}
			found = p
		}
	}
	if found.ResourceID == "" || found.Name == "" || found.Project == "" || !runRegionPattern.MatchString(found.Location) || found.LocationType != "region" || found.DefaultStorageClass != "STANDARD" || found.Autoclass || found.HierarchicalNamespace {
		return provision.BucketStorageProfile{}, catalogReadError(ReadFailureIdentity)
	}
	return found, nil
}
func (catalog PricingCatalog) PricePlannedStorage(plan provision.Plan, bucketID string, usage pricing.RegionalStandardStorageUsage, at time.Time) (PlannedStorageCost, error) {
	fail := func() (PlannedStorageCost, error) { return PlannedStorageCost{}, catalogReadError(ReadFailureIdentity) }
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || !catalog.FreshAt(at) || catalog.request.Account != review.Account || catalog.request.Project != review.Project {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, bucketID, at)
	if err != nil || profile.Project != review.Project || profile.Location != catalog.request.Region {
		return fail()
	}
	cost, err := catalog.PriceRegionalStandardStorage(usage, at)
	if err != nil {
		return PlannedStorageCost{}, err
	}
	until := catalog.validUntil
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	raw, err := json.Marshal(struct {
		Schema     string                         `json:"schema"`
		Plan       string                         `json:"planSha256"`
		Complete   bool                           `json:"completeDeploymentEstimate"`
		Scope      string                         `json:"scope"`
		UsageBasis string                         `json:"usageBasis"`
		Profile    provision.BucketStorageProfile `json:"bucketProfile"`
		Cost       json.RawMessage                `json:"cost"`
		Until      time.Time                      `json:"validUntil"`
	}{"PlannedStorageCostV1", review.DocumentSHA256, false, "one-bucket-standard-capacity-and-operations", "explicit-forecast-assumptions", profile, cost.JSON(), until})
	if err != nil {
		return fail()
	}
	return PlannedStorageCost{review.DocumentSHA256, bucketID, usage, cost, until, raw}, nil
}

// ObservePlannedStorageCost fetches the complete catalog under the saved bucket's
// project/account/location. Its deadline cannot exceed the plan or original read.
func (client *ReadClient) ObservePlannedStorageCost(ctx context.Context, plan provision.Plan, bucketID string, usage pricing.RegionalStandardStorageUsage) (PlannedStorageCost, error) {
	if client == nil || client.clock == nil || client.boundary == nil || ctx == nil || ctx.Err() != nil {
		return PlannedStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	if _, _, err := usage.BaseQuantity(pricing.RegionalStandardCapacity); err != nil {
		return PlannedStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	started := client.clock().UTC()
	review, err := plan.Review(started)
	if err != nil || review.Validity != "current" {
		return PlannedStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	profile, err := plannedStorageProfile(plan, bucketID, started)
	if err != nil {
		return PlannedStorageCost{}, err
	}
	until := started.Add(client.pricingLifetime())
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := client.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: review.Account, Project: profile.Project, Region: profile.Location, Service: pricing.StorageCatalogService})
	if err != nil {
		return PlannedStorageCost{}, err
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return PlannedStorageCost{}, catalogReadError(ReadFailureInvalid)
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return catalog.PricePlannedStorage(plan, bucketID, usage, finished)
}
