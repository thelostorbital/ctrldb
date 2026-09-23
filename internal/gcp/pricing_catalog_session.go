// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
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
	s := &pricingCatalogSession{gate: make(chan struct{}, 1), client: c, until: at.Add(c.evidenceTTL), previous: at, catalogs: map[PricingCatalogRequest]PricingCatalog{}}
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
