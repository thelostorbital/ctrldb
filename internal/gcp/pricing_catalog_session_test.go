// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func pricingSessionFixture(t *testing.T) (*ReadClient, string, PricingCatalogRequest) {
	t.Helper()
	c, sdk, _, _ := publicBootSourceClient(t)
	_, base, _, skus := computeTransferCostFixture(t)
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "'") {
		t.Fatal("unsafe fixture quoting")
	}
	python := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(python, []byte("#!/bin/sh\nprintf '%s' '"+string(raw)+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return c, sdk, base.request
}
func TestPricingSessionReusesExactCatalogWithoutRenewingEvidence(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.ObservePricingCatalog(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	count := len(commandLog(t, sdk))
	if count == 0 {
		t.Fatal("provider not read")
	}
	at := fixedClock().Add(time.Second)
	c.clock = func() time.Time { return at }
	second, err := c.ObservePricingCatalog(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(commandLog(t, sdk)) != count || !first.observedAt.Equal(second.observedAt) || !first.validUntil.Equal(second.validUntil) {
		t.Fatal("renewed/shared scope evidence")
	}
	quote, err := first.catalog.SelectComputeInterzone(r.Region, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	a := PricingQuote{quote: quote, catalog: first}
	b := PricingQuote{quote: quote, catalog: second}
	if !bytes.Equal(a.JSON(), b.JSON()) {
		t.Fatal("receipt was rewritten")
	}
	// Callers may shorten their own value; the stored original is immutable.
	second.validUntil = at
	third, err := c.ObservePricingCatalog(ctx, r)
	if err != nil || !third.validUntil.Equal(first.validUntil) {
		t.Fatal("aliased validity", err)
	}
	other := r
	other.Region = "us-east1"
	regional, err := c.ObservePricingCatalog(ctx, other)
	if err != nil || regional.request != other || len(commandLog(t, sdk)) <= count {
		t.Fatal("region scope borrowed", err)
	}
	count = len(commandLog(t, sdk))
	if _, err := c.ObservePricingCatalog(context.Background(), r); err != nil || len(commandLog(t, sdk)) <= count {
		t.Fatal("reuse escaped command context", err)
	}
	if _, err := c.ReusePricingCatalogs(ctx); err == nil {
		t.Fatal("session deadline renewed")
	}
}
func TestPricingSessionRefusesInvalidationWithoutAnotherProviderRead(t *testing.T) {
	for _, fault := range []string{"expiry", "rollback", "account", "project", "client", "canceled", "service"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r := pricingSessionFixture(t)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx, err := c.ReusePricingCatalogs(parent)
			if err != nil {
				t.Fatal(err)
			}
			first, err := c.ObservePricingCatalog(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			count := len(commandLog(t, sdk))
			caller := c
			changed := r
			switch fault {
			case "expiry":
				c.clock = func() time.Time { return first.validUntil }
			case "rollback":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			case "account":
				changed.Account = "other@example.invalid"
			case "project":
				changed.Project = "other-project"
			case "client":
				copy := *c
				caller = &copy
			case "canceled":
				cancel()
			case "service":
				changed.Service = pricing.StorageCatalogService
			}
			got, err := caller.ObservePricingCatalog(ctx, changed)
			if err == nil || got.FreshAt(fixedClock()) {
				t.Fatal("invalid session returned evidence")
			}
			if fault != "service" && len(commandLog(t, sdk)) != count {
				t.Fatal("invalidated session dispatched")
			}
			count = len(commandLog(t, sdk))
			c.clock = fixedClock
			if got, err := c.ObservePricingCatalog(ctx, r); err == nil || got.FreshAt(fixedClock()) || len(commandLog(t, sdk)) != count {
				t.Fatal("failed session recovered cached evidence")
			}
		})
	}
}
func TestPricingSessionConcurrentRequestsShareOneCompleteRead(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan PricingCatalog, 2)
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); v, err := c.ObservePricingCatalog(ctx, r); results <- v; errs <- err }()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var observed time.Time
	for v := range results {
		if !v.FreshAt(fixedClock()) {
			t.Fatal("partial catalog")
		}
		if !observed.IsZero() && !observed.Equal(v.observedAt) {
			t.Fatal("different observations")
		}
		observed = v.observedAt
	}
	before := len(providerCommandLog(t, sdk))
	if _, err := c.ObservePricingCatalog(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if len(providerCommandLog(t, sdk)) != 2*before {
		t.Fatal("duplicate concurrent provider acquisitions")
	}
}
func TestPricingSessionCanceledWaitDoesNotDispatch(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	session := ctx.Value(pricingCatalogSessionKey{}).(*pricingCatalogSession)
	session.gate <- struct{}{}
	defer func() { <-session.gate }()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	done := make(chan error, 1)
	go func() { _, err := c.ObservePricingCatalog(canceled, r); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancellation ignored")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled request blocked on another read")
	}
	if len(commandLog(t, sdk)) != 0 {
		t.Fatal("canceled wait dispatched")
	}
}

func TestPricingSessionDeadlineStartsBeforeFirstCatalog(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	started := fixedClock()
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return started.Add(c.evidenceTTL / 2) }
	v, err := c.ObservePricingCatalog(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !v.validUntil.Equal(started.Add(c.evidenceTTL)) {
		t.Fatal("acquisition extended command deadline")
	}
	count := len(commandLog(t, sdk))
	c.clock = func() time.Time { return v.validUntil }
	if got, err := c.ObservePricingCatalog(ctx, r); err == nil || got.FreshAt(started) || len(commandLog(t, sdk)) != count {
		t.Fatal("expired catalog refreshed mid-command")
	}
}

func TestPricingSessionRejectsProjectIncarnationDriftAcrossCatalogs(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.ObservePricingCatalog(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`, 0)
	other := r
	other.Region = "us-east1"
	changed, err := c.ObservePricingCatalog(ctx, other)
	if err == nil || changed.FreshAt(fixedClock()) {
		t.Fatal("project incarnation changed inside pricing session", first.projectNumber, changed.projectNumber)
	}
	count := len(commandLog(t, sdk))
	if got, err := c.ObservePricingCatalog(ctx, r); err == nil || got.FreshAt(fixedClock()) || len(commandLog(t, sdk)) != count {
		t.Fatal("identity failure reused earlier evidence")
	}
}

func TestPricingCatalogBatchSharesOneIdentityBracket(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	other := r
	other.Region = "us-east1"
	catalogs, err := c.observePricingCatalogs(context.Background(), []PricingCatalogRequest{r, other})
	if err != nil || len(catalogs) != 2 {
		t.Fatal("batch refused", err)
	}
	// The batch's identity checks bracket all of its catalog pages: an
	// identity read comes first and the final project read follows the last
	// page. (The official client also confirms identity before each page.)
	sent := c.googleIdentity.base.(*gcloudEmulation).sent()
	project := func(request *http.Request) bool {
		return request.URL.Host == "cloudresourcemanager.googleapis.com" && request.URL.Path == "/v1/projects/"+r.Project
	}
	pages, last := 0, -1
	for index, request := range sent {
		if request.URL.Host == "cloudbilling.googleapis.com" {
			pages, last = pages+1, index
		}
	}
	if pages != 2 || last < 0 || sent[0].URL.Host == "cloudbilling.googleapis.com" || last >= len(sent)-1 || !project(sent[len(sent)-1]) {
		t.Fatal("identity not bracketed once", len(sent), pages, last)
	}
	a, b := catalogs[r], catalogs[other]
	if a.request != r || b.request != other || !a.observedAt.Equal(b.observedAt) || !a.validUntil.Equal(b.validUntil) || !a.validUntil.Equal(fixedClock().Add(c.evidenceTTL)) {
		t.Fatal("batch evidence not shared", a.observedAt, b.observedAt)
	}
	foreign := other
	foreign.Project = "other-project"
	for name, requests := range map[string][]PricingCatalogRequest{
		"empty": nil, "duplicate": {r, r}, "foreign project": {r, foreign},
	} {
		before := len(commandLog(t, sdk))
		if _, err := c.observePricingCatalogs(context.Background(), requests); err == nil || len(commandLog(t, sdk)) != before {
			t.Fatalf("%s: accepted or read the provider", name)
		}
	}
}

func TestPricingSessionPrefetchServesLaterRequestsWithoutProviderReads(t *testing.T) {
	c, sdk, r := pricingSessionFixture(t)
	other := r
	other.Region = "us-east1"
	if err := c.PrefetchPricingCatalogs(context.Background(), []PricingCatalogRequest{r}); err == nil {
		t.Fatal("prefetch outside a session accepted")
	}
	ctx, err := c.ReusePricingCatalogs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PrefetchPricingCatalogs(ctx, []PricingCatalogRequest{r, other}); err != nil {
		t.Fatal(err)
	}
	count := len(commandLog(t, sdk))
	first, err := c.ObservePricingCatalog(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.ObservePricingCatalog(ctx, other)
	if err != nil || len(commandLog(t, sdk)) != count {
		t.Fatal("prefetched catalog read again", err)
	}
	if first.request != r || second.request != other || !first.observedAt.Equal(second.observedAt) || !first.validUntil.Equal(fixedClock().Add(c.evidenceTTL)) {
		t.Fatal("prefetch evidence changed", first.observedAt, second.observedAt)
	}
	// Already cached scopes are refused and invalidate the session.
	if err := c.PrefetchPricingCatalogs(ctx, []PricingCatalogRequest{r}); err == nil {
		t.Fatal("repeated prefetch accepted")
	}
	if _, err := c.ObservePricingCatalog(ctx, r); err == nil {
		t.Fatal("session survived a refused prefetch")
	}
}

func TestApprovedPricingCatalogRequestsReadsQuotedScopes(t *testing.T) {
	quote := func(region, service string) string {
		return `{"schema":"ctrldb.ctrlboard.dev/provider-pricing-quote/v1","scope":{"account":"operator@example.invalid","project":"example-project","region":"` + region + `","service":"` + service + `"}}`
	}
	review := []byte(`{"Components":[{"Receipt":{"quotes":[` + quote("us-east1", "services/B") + `,` + quote("us-central1", "services/A") + `]}},{"Receipt":` + quote("us-central1", "services/A") + `}]}`)
	requests, err := ApprovedPricingCatalogRequests(review)
	if err != nil || len(requests) != 2 || requests[0].Service != "services/A" || requests[1].Region != "us-east1" || requests[0].Account != "operator@example.invalid" {
		t.Fatal("scopes", requests, err)
	}
	for _, bad := range []string{`{}`, `not json`, `{"scope":{"account":"a"}}`} {
		if _, err := ApprovedPricingCatalogRequests([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
