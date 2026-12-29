// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

type pricingCatalogSessionKey struct{}
type pricingCatalogSession struct {
	gate                            chan struct{}
	client                          *ReadClient
	until, previous                 time.Time
	account, project, projectNumber string
	catalogs                        map[PricingCatalogRequest]PricingCatalog
	failed                          bool
}

// ReusePricingCatalogs starts a command-scoped collection of fresh, opaque
// catalog observations. Repeated exact requests share the original observation;
// acquisition times and expiry are never renewed. Expiry, clock rollback,
// identity drift or any failed acquisition invalidates the whole collection.
// Other provider reads (inventory, permissions, ownership) are never cached.
// The caller must retain its bounded command context and cancel it on exit.
func (c *ReadClient) ReusePricingCatalogs(ctx context.Context) (context.Context, error) {
	if c == nil || c.clock == nil || c.boundary == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || ctx.Value(pricingCatalogSessionKey{}) != nil {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	at := c.clock().UTC()
	if at.IsZero() {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	s := &pricingCatalogSession{gate: make(chan struct{}, 1), client: c, until: at.Add(c.pricingLifetime()), previous: at, catalogs: map[PricingCatalogRequest]PricingCatalog{}}
	return context.WithValue(ctx, pricingCatalogSessionKey{}, s), nil
}

func (s *pricingCatalogSession) observe(ctx context.Context, c *ReadClient, r PricingCatalogRequest) (PricingCatalog, error) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return PricingCatalog{}, catalogReadError(ReadFailureInvalid)
	}
	fail := func() (PricingCatalog, error) {
		s.failed = true
		return PricingCatalog{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c != s.client || c.clock == nil || ctx.Err() != nil || s.failed {
		return fail()
	}
	at := c.clock().UTC()
	if at.Before(s.previous) || !at.Before(s.until) {
		return fail()
	}
	s.previous = at
	if s.account != "" && (r.Account != s.account || r.Project != s.project) {
		return fail()
	}
	if v, ok := s.catalogs[r]; ok {
		if !v.FreshAt(at) {
			return fail()
		}
		return v, nil
	}
	// Bound retention of large catalogs. Ordinary provisioning needs fewer than
	// sixteen exact service/region pairs; unsupported expansion fails closed.
	if len(s.catalogs) >= 16 {
		return fail()
	}
	v, err := c.observePricingCatalog(ctx, r)
	if err != nil {
		s.failed = true
		return PricingCatalog{}, err
	}
	ended := c.clock().UTC()
	if ctx.Err() != nil || ended.Before(at) || !ended.Before(s.until) || !v.FreshAt(ended) || v.request != r || (s.projectNumber != "" && s.projectNumber != v.projectNumber) {
		return fail()
	}
	if s.until.Before(v.validUntil) {
		v.validUntil = s.until
	}
	s.previous = ended
	s.account, s.project, s.projectNumber = r.Account, r.Project, v.projectNumber
	s.catalogs[r] = v
	return v, nil
}

// PrefetchPricingCatalogs fills the context's reuse session with one
// identity-bracketed batch read of the given distinct catalogs, so later exact
// requests share that observation instead of each reading identity and pages
// again. Nothing is renewed: the batch keeps the session deadline and its own
// evidence origin. Requests outside the batch are still read on demand. Any
// failure invalidates the whole session.
func (c *ReadClient) PrefetchPricingCatalogs(ctx context.Context, requests []PricingCatalogRequest) error {
	if ctx == nil {
		return catalogReadError(ReadFailureInvalid)
	}
	s, ok := ctx.Value(pricingCatalogSessionKey{}).(*pricingCatalogSession)
	if !ok {
		return catalogReadError(ReadFailureInvalid)
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return catalogReadError(ReadFailureInvalid)
	}
	fail := func() error {
		s.failed = true
		return catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c != s.client || c.clock == nil || ctx.Err() != nil || s.failed || len(requests) == 0 || len(s.catalogs)+len(requests) > 16 {
		return fail()
	}
	at := c.clock().UTC()
	if at.Before(s.previous) || !at.Before(s.until) {
		return fail()
	}
	for _, r := range requests {
		if _, cached := s.catalogs[r]; cached || (s.account != "" && (r.Account != s.account || r.Project != s.project)) {
			return fail()
		}
	}
	catalogs, err := c.observePricingCatalogs(ctx, requests)
	if err != nil {
		s.failed = true
		return err
	}
	ended := c.clock().UTC()
	if ctx.Err() != nil || ended.Before(at) || !ended.Before(s.until) {
		return fail()
	}
	for _, r := range requests {
		v, ok := catalogs[r]
		if !ok || !v.FreshAt(ended) || v.request != r || (s.projectNumber != "" && s.projectNumber != v.projectNumber) {
			return fail()
		}
		if s.until.Before(v.validUntil) {
			v.validUntil = s.until
		}
		s.catalogs[r] = v
		s.account, s.project, s.projectNumber = r.Account, r.Project, v.projectNumber
	}
	s.previous = ended
	return nil
}

// ApprovedPricingCatalogRequests lists the distinct catalog scopes quoted in an
// approved cost review, in a stable order, for PrefetchPricingCatalogs. It
// reads scope labels only; every price is still observed fresh.
func ApprovedPricingCatalogRequests(review []byte) ([]PricingCatalogRequest, error) {
	var document any
	if err := json.Unmarshal(review, &document); err != nil {
		return nil, catalogReadError(ReadFailureSchema)
	}
	seen := map[PricingCatalogRequest]bool{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if scope, ok := v["scope"].(map[string]any); ok {
				var r PricingCatalogRequest
				r.Account, _ = scope["account"].(string)
				r.Project, _ = scope["project"].(string)
				r.Region, _ = scope["region"].(string)
				r.Service, _ = scope["service"].(string)
				if r.Account != "" && r.Project != "" && r.Region != "" && r.Service != "" {
					seen[r] = true
				}
			}
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(document)
	if len(seen) == 0 || len(seen) > 16 {
		return nil, catalogReadError(ReadFailureSchema)
	}
	requests := make([]PricingCatalogRequest, 0, len(seen))
	for r := range seen {
		requests = append(requests, r)
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].Service != requests[j].Service {
			return requests[i].Service < requests[j].Service
		}
		return requests[i].Region < requests[j].Region
	})
	return requests, nil
}
