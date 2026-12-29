// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// PlannedStorageCopyCost prices only forecast bytes copied from the saved home
// backup bucket to its independent regional DR bucket. Operation counts must be
// included separately in the source/destination bucket forecasts.
type PlannedStorageCopyCost struct {
	planHash                          string
	seconds, transferredBytes, micros int64
	quote                             PricingQuote
	validUntil                        time.Time
	document                          []byte
}

func (value PlannedStorageCopyCost) JSON() []byte { return bytes.Clone(value.document) }
func (value PlannedStorageCopyCost) FreshFor(plan provision.Plan, seconds, transferredBytes int64, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && review.DocumentSHA256 == value.planHash && seconds == value.seconds && transferredBytes == value.transferredBytes && len(value.document) > 0 && at.Before(value.validUntil) && value.quote.FreshAt(at)
}
func (value PlannedStorageCopyCost) Micros(plan provision.Plan, seconds, transferredBytes int64, at time.Time) (int64, error) {
	if !value.FreshFor(plan, seconds, transferredBytes, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return value.micros, nil
}
func plannedStorageCopyProfiles(plan provision.Plan, at time.Time) (provision.BucketStorageProfile, provision.BucketStorageProfile, error) {
	source, err := plannedStorageProfile(plan, "backup", at)
	if err != nil {
		return source, provision.BucketStorageProfile{}, err
	}
	destination, err := plannedStorageProfile(plan, "dr-backup", at)
	if err != nil || source.Project != destination.Project || source.Name == destination.Name || source.Location == destination.Location {
		return source, destination, catalogReadError(ReadFailureIdentity)
	}
	return source, destination, nil
}
func (catalog PricingCatalog) PricePlannedStorageCopy(plan provision.Plan, seconds, transferredBytes int64, at time.Time) (PlannedStorageCopyCost, error) {
	fail := func() (PlannedStorageCopyCost, error) {
		return PlannedStorageCopyCost{}, catalogReadError(ReadFailureInvalid)
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || seconds <= 0 || transferredBytes < 0 || !catalog.FreshAt(at) || catalog.request.Service != pricing.StorageCatalogService || catalog.request.Account != review.Account || catalog.request.Project != review.Project {
		return fail()
	}
	source, destination, err := plannedStorageCopyProfiles(plan, at)
	if err != nil || source.Project != catalog.request.Project || source.Location != catalog.request.Region {
		return fail()
	}
	selected, err := catalog.catalog.SelectRegionalStorageCopy(source.Location, destination.Location, at)
	if err != nil {
		return PlannedStorageCopyCost{}, catalogReadError(ReadFailureSchema)
	}
	quote := PricingQuote{quote: selected, catalog: catalog}
	amount, err := quote.ConservativeMicros(json.Number(strconv.FormatInt(transferredBytes, 10)), "By", at)
	if err != nil {
		return fail()
	}
	until := catalog.validUntil
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	raw, err := json.Marshal(struct {
		Schema      string                         `json:"schema"`
		Plan        string                         `json:"planSha256"`
		Complete    bool                           `json:"completeDeploymentEstimate"`
		Scope       string                         `json:"scope"`
		Currency    string                         `json:"currency"`
		Seconds     int64                          `json:"seconds"`
		Bytes       int64                          `json:"transferredBytes"`
		Subtotal    int64                          `json:"subtotalMicros"`
		Source      provision.BucketStorageProfile `json:"sourceBucket"`
		Destination provision.BucketStorageProfile `json:"destinationBucket"`
		Quote       json.RawMessage                `json:"quote"`
		Until       time.Time                      `json:"validUntil"`
	}{"PlannedStorageCopyCostV1", review.DocumentSHA256, false, "home-backup-to-dr-transfer-bytes-only", "USD", seconds, transferredBytes, amount, source, destination, quote.JSON(), until})
	if err != nil {
		return fail()
	}
	return PlannedStorageCopyCost{review.DocumentSHA256, seconds, transferredBytes, amount, quote, until, raw}, nil
}

// ObservePlannedStorageCopyCost performs read-only pricing discovery. The byte
// forecast is a total for the interval, not a per-second rate or observed copy.
func (client *ReadClient) ObservePlannedStorageCopyCost(ctx context.Context, plan provision.Plan, seconds, transferredBytes int64) (PlannedStorageCopyCost, error) {
	fail := func() (PlannedStorageCopyCost, error) {
		return PlannedStorageCopyCost{}, catalogReadError(ReadFailureInvalid)
	}
	if client == nil || client.clock == nil || client.boundary == nil || ctx == nil || ctx.Err() != nil || seconds <= 0 || transferredBytes < 0 {
		return fail()
	}
	started := client.clock().UTC()
	review, err := plan.Review(started)
	if err != nil || review.Validity != "current" {
		return fail()
	}
	source, _, err := plannedStorageCopyProfiles(plan, started)
	if err != nil {
		return fail()
	}
	until := started.Add(client.pricingLifetime())
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := client.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: review.Account, Project: source.Project, Region: source.Location, Service: pricing.StorageCatalogService})
	if err != nil {
		return PlannedStorageCopyCost{}, err
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return catalog.PricePlannedStorageCopy(plan, seconds, transferredBytes, finished)
}
