// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"strconv"
	"time"
)

// PlannedInternetCost is a destination-independent Premium Tier estimate for
// explicit total outbound bytes. NAT processing and private transfer are extra.
// It is neither observed traffic nor an enforced spending limit.
type PlannedInternetCost struct {
	planHash                       string
	seconds, outboundBytes, micros int64
	quotes                         []PricingQuote
	validUntil                     time.Time
	document                       []byte
}

func (v PlannedInternetCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedInternetCost) FreshFor(p provision.Plan, seconds, outboundBytes int64, at time.Time) bool {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || r.DocumentSHA256 != v.planHash || seconds != v.seconds || outboundBytes != v.outboundBytes || len(v.document) == 0 || len(v.quotes) != len(pricing.PremiumInternetDestinations()) || !at.Before(v.validUntil) {
		return false
	}
	for _, q := range v.quotes {
		if !q.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedInternetCost) Micros(p provision.Plan, seconds, outboundBytes int64, at time.Time) (int64, error) {
	if !v.FreshFor(p, seconds, outboundBytes, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}
func plannedInternetRegion(p provision.Plan, at time.Time) (string, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return "", catalogReadError(ReadFailureInvalid)
	}
	requests, err := p.NetworkRequests(at)
	if err != nil {
		return "", err
	}
	region := ""
	for _, request := range requests {
		if request.ResourceID != "router" {
			continue
		}
		if region != "" || request.Project != r.Project || request.Collection != "routers" || request.Region == "" {
			return "", catalogReadError(ReadFailureIdentity)
		}
		// An omitted tier follows the mutable project default. Require an
		// explicit PREMIUM tier in the saved request, including for zero bytes.
		var body struct {
			NATs []struct {
				Type       string `json:"type"`
				Allocation string `json:"natIpAllocateOption"`
				Tier       string `json:"autoNetworkTier"`
			} `json:"nats"`
		}
		if json.Unmarshal(request.Body, &body) != nil || len(body.NATs) != 1 || body.NATs[0].Type != "PUBLIC" || body.NATs[0].Allocation != "AUTO_ONLY" || body.NATs[0].Tier != "PREMIUM" {
			return "", catalogReadError(ReadFailureIdentity)
		}
		region = request.Region
	}
	if region == "" {
		return "", catalogReadError(ReadFailureIdentity)
	}
	return region, nil
}
func (c PricingCatalog) PricePlannedInternet(p provision.Plan, seconds, outboundBytes int64, at time.Time) (PlannedInternetCost, error) {
	fail := func() (PlannedInternetCost, error) {
		return PlannedInternetCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || seconds <= 0 || outboundBytes < 0 || !c.FreshAt(at) {
		return fail()
	}
	region, err := plannedInternetRegion(p, at)
	if err != nil || c.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: region, Service: pricing.ComputeCatalogService}) {
		return fail()
	}
	selected, err := c.catalog.SelectPremiumInternetDestinations(region, at)
	if err != nil {
		return PlannedInternetCost{}, catalogReadError(ReadFailureSchema)
	}
	v := PlannedInternetCost{planHash: r.DocumentSHA256, seconds: seconds, outboundBytes: outboundBytes, validUntil: c.validUntil}
	if r.ExpiresAt.Before(v.validUntil) {
		v.validUntil = r.ExpiresAt
	}
	type candidate struct {
		Destination string          `json:"destination"`
		Amount      int64           `json:"amountMicros"`
		Quote       json.RawMessage `json:"quote"`
	}
	var candidates []candidate
	destinations := pricing.PremiumInternetDestinations()
	for i, q := range selected {
		quote := PricingQuote{quote: q, catalog: c}
		amount, err := quote.ConservativeMicros(json.Number(strconv.FormatInt(outboundBytes, 10)), "By", at)
		if err != nil || amount < 0 {
			return fail()
		}
		if amount > v.micros {
			v.micros = amount
		}
		v.quotes = append(v.quotes, quote)
		candidates = append(candidates, candidate{destinations[i], amount, quote.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema     string      `json:"schema"`
		Plan       string      `json:"planSha256"`
		Complete   bool        `json:"completeDeploymentEstimate"`
		Scope      string      `json:"scope"`
		Currency   string      `json:"currency"`
		Region     string      `json:"sourceRegion"`
		Seconds    int64       `json:"seconds"`
		Bytes      int64       `json:"outboundBytes"`
		Subtotal   int64       `json:"subtotalMicros"`
		Basis      string      `json:"estimateBasis"`
		Candidates []candidate `json:"destinationCandidates"`
		Until      time.Time   `json:"validUntil"`
	}{"PlannedInternetCostV1", v.planHash, false, "premium-internet-outbound-only", "USD", region, seconds, outboundBytes, v.micros, "maximum-destination-charge-for-total-bytes", candidates, v.validUntil})
	if err != nil {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) ObservePlannedInternetCost(ctx context.Context, p provision.Plan, seconds, outboundBytes int64) (PlannedInternetCost, error) {
	fail := func() (PlannedInternetCost, error) {
		return PlannedInternetCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.clock == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || seconds <= 0 || outboundBytes < 0 {
		return fail()
	}
	started := c.clock().UTC()
	r, err := p.Review(started)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	region, err := plannedInternetRegion(p, started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.pricingLifetime())
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: region, Service: pricing.ComputeCatalogService})
	if err != nil {
		return PlannedInternetCost{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return catalog.PricePlannedInternet(p, seconds, outboundBytes, finished)
}
