// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// PlannedPublicNATCost binds explicit forecast assumptions to the reviewed
// router request. It neither observes allocated addresses nor authorizes apply.
type PlannedPublicNATCost struct {
	planHash   string
	usage      pricing.PublicNATUsage
	cost       PublicNATCost
	validUntil time.Time
	document   []byte
}

func (value PlannedPublicNATCost) JSON() []byte { return bytes.Clone(value.document) }
func (value PlannedPublicNATCost) FreshFor(plan provision.Plan, usage pricing.PublicNATUsage, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && len(value.document) > 0 && review.DocumentSHA256 == value.planHash && usage == value.usage && at.Before(value.validUntil) && value.cost.FreshAt(at)
}

// PricePlannedPublicNAT requires the original catalog account/project and the
// region of the router body actually saved in the plan. Expiry is the earlier
// of the plan and catalog deadlines. All usage counts remain explicit assumptions.
func (catalog PricingCatalog) PricePlannedPublicNAT(plan provision.Plan, usage pricing.PublicNATUsage, at time.Time) (PlannedPublicNATCost, error) {
	fail := func() (PlannedPublicNATCost, error) {
		return PlannedPublicNATCost{}, catalogReadError(ReadFailureIdentity)
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || catalog.request.Account != review.Account || catalog.request.Project != review.Project || !catalog.FreshAt(at) || usage.Seconds < 60 || usage.AssignedVMs < 1 {
		return fail()
	}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	var router *provision.NetworkCreationRequest
	for i := range requests {
		if requests[i].ResourceID == "router" {
			if router != nil {
				return fail()
			}
			router = &requests[i]
		}
	}
	if router == nil || router.Collection != "routers" || router.Project != review.Project || router.Region != catalog.request.Region {
		return fail()
	}
	cost, err := catalog.PricePublicNAT(usage, at)
	if err != nil {
		return PlannedPublicNATCost{}, err
	}
	until := catalog.validUntil
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	data, err := json.Marshal(struct {
		Schema     string                           `json:"schema"`
		PlanHash   string                           `json:"planSha256"`
		Complete   bool                             `json:"completeDeploymentEstimate"`
		Scope      string                           `json:"scope"`
		UsageBasis string                           `json:"usageBasis"`
		Router     provision.NetworkCreationRequest `json:"routerRequest"`
		Cost       json.RawMessage                  `json:"cost"`
		ValidUntil time.Time                        `json:"validUntil"`
	}{"PlannedPublicNATCostV1", review.DocumentSHA256, false, "public-nat-only", "explicit-forecast-assumptions", *router, cost.JSON(), until})
	if err != nil {
		return fail()
	}
	return PlannedPublicNATCost{review.DocumentSHA256, usage, cost, until, data}, nil
}
