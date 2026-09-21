// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func plannedNATFixture(t *testing.T) (provision.Plan, PricingCatalog, time.Time) {
	t.Helper()
	plan, _, compute := plannedCostFixture(t)
	catalog, old := natCostCatalog(t, nil)
	// Reparse the fictional SKU bodies at the fixture's current observation time.
	var skus []json.RawMessage
	for _, product := range []pricing.PublicNATProduct{pricing.PublicNATGateway, pricing.PublicNATIP, pricing.PublicNATData} {
		q, err := catalog.SelectPublicNAT(product, old)
		if err != nil {
			t.Fatal(err)
		}
		skus = append(skus, q.quote.JSON())
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	at := fixedClock()
	parsed, err := pricing.ParseCatalog(pricing.NetworkingCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	catalog.catalog = parsed
	catalog.request = compute.request
	catalog.request.Service = pricing.NetworkingCatalogService
	catalog.observedAt = at
	catalog.validUntil = at.Add(time.Minute)
	return plan, catalog, at
}
func TestPlannedNATCostBindsPlanUsageScopeAndDeadline(t *testing.T) {
	plan, catalog, at := plannedNATFixture(t)
	usage := pricing.PublicNATUsage{Seconds: 3600, AssignedVMs: 1, ExternalIPs: 1}
	value, err := catalog.PricePlannedPublicNAT(plan, usage, at)
	if err != nil {
		t.Fatal(err)
	}
	if !value.FreshFor(plan, usage, at) || value.FreshFor(plan, usage, catalog.validUntil) || value.FreshFor(provision.Plan{}, usage, at) {
		t.Fatal("freshness binding lost")
	}
	for _, mutate := range []func(*pricing.PublicNATUsage){func(u *pricing.PublicNATUsage) { u.Seconds++ }, func(u *pricing.PublicNATUsage) { u.AssignedVMs++ }, func(u *pricing.PublicNATUsage) { u.ExternalIPs++ }, func(u *pricing.PublicNATUsage) { u.InboundBytes++ }, func(u *pricing.PublicNATUsage) { u.OutboundBytes++ }} {
		changed := usage
		mutate(&changed)
		if value.FreshFor(plan, changed, at) {
			t.Fatal("changed assumptions accepted")
		}
	}
	var wire struct {
		PlanHash   string `json:"planSha256"`
		Complete   bool   `json:"completeDeploymentEstimate"`
		Scope      string
		UsageBasis string
		Router     provision.NetworkCreationRequest `json:"routerRequest"`
	}
	if err := json.Unmarshal(value.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	if wire.PlanHash != review.DocumentSHA256 || wire.Complete || wire.Scope != "public-nat-only" || wire.UsageBasis != "explicit-forecast-assumptions" || wire.Router.ResourceID != "router" {
		t.Fatal("receipt binding missing")
	}
	copy := value.JSON()
	copy[0] = 0
	if !json.Valid(value.JSON()) {
		t.Fatal("mutable receipt")
	}
	// A longer catalog lifetime must never extend the plan lifetime.
	catalog.validUntil = review.ExpiresAt.Add(time.Hour)
	value, err = catalog.PricePlannedPublicNAT(plan, usage, at)
	if err != nil {
		t.Fatal(err)
	}
	if !value.validUntil.Equal(review.ExpiresAt) || value.FreshFor(plan, usage, review.ExpiresAt) {
		t.Fatal("plan deadline extended")
	}
}
func TestPlannedNATCostRefusesForeignCatalogOrInvalidUsage(t *testing.T) {
	plan, catalog, at := plannedNATFixture(t)
	usage := pricing.PublicNATUsage{Seconds: 60, AssignedVMs: 1, ExternalIPs: 1}
	for _, mutate := range []func(*PricingCatalog){func(c *PricingCatalog) { c.request.Account = "other@example.invalid" }, func(c *PricingCatalog) { c.request.Project = "other-project" }, func(c *PricingCatalog) { c.request.Region = "us-east1" }, func(c *PricingCatalog) { c.request.Service = pricing.ComputeCatalogService }, func(c *PricingCatalog) { c.validUntil = at }} {
		changed := catalog
		mutate(&changed)
		v, err := changed.PricePlannedPublicNAT(plan, usage, at)
		if err == nil || v.JSON() != nil {
			t.Fatal("foreign or stale quote accepted")
		}
	}
	for _, u := range []pricing.PublicNATUsage{{Seconds: 59, AssignedVMs: 1, ExternalIPs: 1}, {Seconds: 60, ExternalIPs: 1}, {Seconds: 60, AssignedVMs: 1}} {
		if _, err := catalog.PricePlannedPublicNAT(plan, u, at); err == nil {
			t.Fatal("invalid deployment assumptions")
		}
	}
	if _, err := catalog.PricePlannedPublicNAT(provision.Plan{}, usage, at); err == nil {
		t.Fatal("missing plan accepted")
	}
}

func TestPlannedNATObserverRejectsBeforeDispatch(t *testing.T) {
	usage := pricing.PublicNATUsage{Seconds: 60, AssignedVMs: 1, ExternalIPs: 1}
	if _, err := (*ReadClient)(nil).ObservePlannedPublicNATCost(context.Background(), provision.Plan{}, usage); err == nil {
		t.Fatal("nil client accepted")
	}
	client, _, _ := pricingBridgeFixture(t, "exit 91\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx, context.Background()} {
		if _, err := client.ObservePlannedPublicNATCost(c, provision.Plan{}, usage); err == nil {
			t.Fatal("canceled or missing plan accepted")
		}
	}
}
