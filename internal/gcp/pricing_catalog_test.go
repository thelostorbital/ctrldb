// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

func pricingBridgeFixture(t *testing.T, body string) (*ReadClient, runner.Request) {
	t.Helper()
	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\n" + body
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	client := &ReadClient{boundary: boundary, clock: func() time.Time { return now }}
	return client, validProcessRequest(executable)
}
func pricingBridgeTarget() sdkPricingCatalogTarget {
	return sdkPricingCatalogTarget{Account: "operator@example.invalid", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"}
}

// pricingPagesFixture is a read client whose official pricing client is
// served by serve behind the identity fixture; dispatched counts the catalog
// page requests that reached the provider.
func pricingPagesFixture(t *testing.T, serve func(*http.Request) (int, string)) (*ReadClient, *atomic.Int32) {
	t.Helper()
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
	base := r.base
	dispatched := new(atomic.Int32)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cloudbilling.googleapis.com" {
			return base.RoundTrip(req)
		}
		dispatched.Add(1)
		status, body := serve(req)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(body)),
			Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	return &ReadClient{googleIdentity: r, clock: func() time.Time { return now }}, dispatched
}

func pricingPagesBody(body string) func(*http.Request) (int, string) {
	return func(*http.Request) (int, string) { return http.StatusOK, body }
}

func TestPricingCatalogPagesNoPartialSuccess(t *testing.T) {
	for name, serve := range map[string]func(*http.Request) (int, string){
		"loop": pricingPagesBody(`{"skus":[],"nextPageToken":"again"}`),
		"failed": func(*http.Request) (int, string) {
			return http.StatusServiceUnavailable, `{"skus":[]}`
		},
		"malformed": pricingPagesBody(`{`),
		"unknown":   pricingPagesBody(`{"skus":[],"partial":true}`),
		"duplicate": pricingPagesBody(`{"skus":[],"skus":[]}`),
	} {
		t.Run(name, func(t *testing.T) {
			client, dispatched := pricingPagesFixture(t, serve)
			now := client.clock()
			pages, err := client.readPricingPages(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now.Add(time.Minute))
			if err == nil || pages != nil || dispatched.Load() == 0 {
				t.Fatal("partial evidence escaped", err)
			}
		})
	}
}

// Live attempt 125: during Google's daily price-list rollout one complete read
// repeated SKUs across a page boundary. The whole catalog is read again; pages
// from different reads are never combined, and the repeats are bounded.
func TestPricingCatalogRereadsInconsistentCatalog(t *testing.T) {
	wait := pricingCatalogRereadWait
	pricingCatalogRereadWait = time.Millisecond
	t.Cleanup(func() { pricingCatalogRereadWait = wait })
	sku := func(id string) string {
		return `{"name":"services/AAAA-BBBB-CCCC/skus/` + id + `","skuId":"` + id + `","serviceProviderName":"Google"}`
	}
	for _, c := range []struct {
		name        string
		consistent  int // the complete read (1-based) whose pages agree; 0 for none
		wantReads   int32
		wantSuccess bool
	}{{"second read consistent", 2, 2, true}, {"never consistent", 0, pricingCatalogReads, false}} {
		t.Run(c.name, func(t *testing.T) {
			var reads atomic.Int32
			client, dispatched := pricingPagesFixture(t, func(req *http.Request) (int, string) {
				if req.URL.Query().Get("pageToken") == "" {
					reads.Add(1)
					return http.StatusOK, `{"skus":[` + sku("1111-2222-3333") + `],"nextPageToken":"next"}`
				}
				second := "1111-2222-3333"
				if int(reads.Load()) == c.consistent {
					second = "4444-5555-6666"
				}
				return http.StatusOK, `{"skus":[` + sku(second) + `]}`
			})
			now := client.clock()
			// Only the consistent read parses, so success means its pages were used.
			_, observed, err := client.readPricingCatalog(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now.Add(time.Minute))
			if (err == nil) != c.wantSuccess || reads.Load() != c.wantReads || dispatched.Load() != 2*c.wantReads || c.wantSuccess && observed.IsZero() {
				t.Fatal("reread behavior", err, reads.Load(), dispatched.Load())
			}
		})
	}
	// No repeat that would outlast the observation window. The window is also
	// each page's real request timeout, so it must leave a slow runner time
	// for the first read (GitHub macOS and race runs, bed0277, failed at 1 ms).
	pricingCatalogRereadWait = time.Minute
	client, dispatched := pricingPagesFixture(t, pricingPagesBody(`{"skus":[`+sku("1111-2222-3333")+`,`+sku("1111-2222-3333")+`]}`))
	now := client.clock()
	if _, _, err := client.readPricingCatalog(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now.Add(30*time.Second)); err == nil || dispatched.Load() != 1 {
		t.Fatal("reread past the observation window", dispatched.Load())
	}
}

func TestPricingCatalogPagesTokenAndTimeBinding(t *testing.T) {
	client, dispatched := pricingPagesFixture(t, func(req *http.Request) (int, string) {
		switch token := req.URL.Query().Get("pageToken"); {
		case !req.URL.Query().Has("pageToken") || token == "":
			return http.StatusOK, `{"skus":[],"nextPageToken":"next"}`
		case token == "next":
			return http.StatusOK, `{"skus":[]}`
		}
		return http.StatusBadRequest, `{"error":{"code":400}}`
	})
	now := client.clock()
	pages, err := client.readPricingPages(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now.Add(time.Minute))
	if err != nil || len(pages) != 2 || pages[0].RequestedToken != "" || pages[1].RequestedToken != "next" || !pages[0].ObservedAt.Equal(now) || dispatched.Load() != 2 {
		t.Fatal("pagination mismatch", err)
	}
	if _, err := client.readPricingPages(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now); err == nil || dispatched.Load() != 2 {
		t.Fatal("expired read dispatched")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.readPricingPages(ctx, runner.Request{}, pricingBridgeTarget(), now, now.Add(time.Minute)); err == nil || dispatched.Load() != 2 {
		t.Fatal("canceled read accepted")
	}
	client.clock = func() time.Time { return now.Add(-time.Second) }
	if _, err := client.readPricingPages(context.Background(), runner.Request{}, pricingBridgeTarget(), now, now.Add(time.Minute)); err == nil || dispatched.Load() != 2 {
		t.Fatal("clock rollback accepted")
	}
}

func TestPricingCatalogQuotesExpireAndKeepScope(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"skus":[{"name":"services/AAAA-BBBB-CCCC/skus/DDDD-EEEE-FFFF","skuId":"DDDD-EEEE-FFFF","description":"Fictional <&> price","serviceProviderName":"Google","category":{"serviceDisplayName":"Fictional","resourceFamily":"Storage","resourceGroup":"Disk","usageType":"OnDemand"},"serviceRegions":["us-central1"],"geoTaxonomy":{"type":"REGIONAL","regions":["us-central1"]},"pricingInfo":[{"effectiveTime":"2026-09-01T00:00:00Z","pricingExpression":{"usageUnit":"h","baseUnit":"s","baseUnitConversionFactor":3600,"tieredRates":[{"unitPrice":{"currencyCode":"USD","nanos":1000}}]}}]}]}`)
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	raw = formatted.Bytes()
	parsed, err := pricing.ParseCatalog("services/AAAA-BBBB-CCCC", []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	scope := PricingCatalogRequest{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", Service: "services/AAAA-BBBB-CCCC"}
	catalog := PricingCatalog{catalog: parsed, request: scope, projectNumber: "123456789", observedAt: now, validUntil: now.Add(time.Minute)}
	category := pricing.CatalogCategory{ServiceDisplayName: "Fictional", ResourceFamily: "Storage", ResourceGroup: "Disk", UsageType: "OnDemand"}
	if _, err := catalog.SelectInfrastructure(pricing.E2Core, now); err == nil {
		t.Fatal("foreign catalog accepted for compute rate")
	}
	if _, err := (PricingCatalog{}).SelectInfrastructure(pricing.E2Core, now); err == nil {
		t.Fatal("zero catalog accepted for compute rate")
	}
	quote, err := catalog.Select("services/AAAA-BBBB-CCCC/skus/DDDD-EEEE-FFFF", category, now)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := quote.ConservativeMicros("3600", "s", now); err != nil || amount != 1 {
		t.Fatal(amount, err)
	}
	var receipt struct {
		Scope         PricingCatalogRequest `json:"scope"`
		ProjectNumber string                `json:"projectNumber"`
	}
	if err := json.Unmarshal(quote.JSON(), &receipt); err != nil || receipt.Scope != scope || receipt.ProjectNumber != "123456789" {
		t.Fatal("scope lost", err)
	}
	var wire struct {
		SKU      json.RawMessage `json:"sku"`
		Revision string          `json:"skuRevision"`
	}
	if err := json.Unmarshal(quote.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(wire.SKU)
	if wire.Revision != hex.EncodeToString(hash[:]) {
		t.Fatal("serialized SKU hash mismatch")
	}
	copied := quote.JSON()
	copied[0] = 0
	if !json.Valid(quote.JSON()) {
		t.Fatal("aliased JSON")
	}
	for _, at := range []time.Time{time.Time{}, now.Add(-time.Nanosecond), catalog.validUntil} {
		if quote.FreshAt(at) {
			t.Fatal("stale quote fresh")
		}
		if _, err := quote.ConservativeMicros("1", "h", at); err == nil {
			t.Fatal("stale computation")
		}
		if _, err := catalog.Select("services/AAAA-BBBB-CCCC/skus/DDDD-EEEE-FFFF", category, at); err == nil {
			t.Fatal("expired selection")
		}
	}
	if (PricingCatalog{}).FreshAt(now) || (PricingQuote{}).FreshAt(now) || (PricingQuote{}).JSON() != nil {
		t.Fatal("zero evidence accepted")
	}
	if _, err := (*ReadClient)(nil).ObservePricingCatalog(context.Background(), scope); err == nil {
		t.Fatal("nil client accepted")
	}
}

func TestPricingCatalogTimedOutPageIsDiscarded(t *testing.T) {
	client, dispatched := pricingPagesFixture(t, func(req *http.Request) (int, string) {
		select {
		case <-req.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return http.StatusOK, `{"skus":[]}`
	})
	// The page is bounded by the remaining evidence window, not by the
	// general read timeout the request arrived with.
	now := client.clock()
	started := time.Now()
	pages, err := client.readPricingPages(context.Background(), runner.Request{Timeout: time.Minute}, pricingBridgeTarget(), now, now.Add(500*time.Millisecond))
	if err == nil || pages != nil || dispatched.Load() != 1 || time.Since(started) >= 5*time.Second {
		t.Fatal("timed-out page escaped", err)
	}
}

func TestPricingCatalogPageMayOutlastGeneralReadTimeout(t *testing.T) {
	client, _ := pricingPagesFixture(t, func(*http.Request) (int, string) {
		time.Sleep(300 * time.Millisecond)
		return http.StatusOK, `{"skus":[]}`
	})
	now := client.clock()
	pages, err := client.readPricingPages(context.Background(), runner.Request{Timeout: 100 * time.Millisecond}, pricingBridgeTarget(), now, now.Add(time.Minute))
	if err != nil || len(pages) != 1 {
		t.Fatal("slow page inside the evidence window refused", err)
	}
}
