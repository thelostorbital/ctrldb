// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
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
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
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
	before := len(commandLog(t, sdk))
	if _, err := c.ObservePricingCatalog(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if len(commandLog(t, sdk)) != 2*before {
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
