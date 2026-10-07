// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

func pricingBridgeFixture(t *testing.T, body string) (*ReadClient, sdkRuntime, runner.Request) {
	t.Helper()
	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\n" + body
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	client := &ReadClient{boundary: boundary, clock: func() time.Time { return now }}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	return client, runtime, validProcessRequest(executable)
}
func pricingBridgeTarget() sdkPricingCatalogTarget {
	return sdkPricingCatalogTarget{Account: "operator@example.invalid", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"}
}

func TestPricingCatalogBridgeClosedTargetAndInterpreter(t *testing.T) {
	client, runtime, request := pricingBridgeFixture(t, "printf '%s' '{\"skus\":[]}'\n")
	target := pricingBridgeTarget()
	if _, err := client.boundary.runSDKPricingCatalog(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*sdkPricingCatalogTarget){
		func(x *sdkPricingCatalogTarget) { x.Account = "" }, func(x *sdkPricingCatalogTarget) { x.Project = "" },
		func(x *sdkPricingCatalogTarget) { x.Service = "https://example.invalid/" }, func(x *sdkPricingCatalogTarget) { x.Service = "services/AAAA-BBBB-CCCC/skus/1111-2222-3333" },
		func(x *sdkPricingCatalogTarget) { x.PageToken = "next\n" }, func(x *sdkPricingCatalogTarget) { x.PageToken = strings.Repeat("x", 4097) },
	} {
		changed := target
		mutate(&changed)
		if _, err := client.boundary.runSDKPricingCatalog(context.Background(), request, runtime, changed); err == nil {
			t.Fatal("expanded target accepted")
		}
	}
	changed := request
	changed.Environment = append([]runner.EnvironmentVariable(nil), request.Environment...)
	changed.Environment[0].Value = "/unapproved"
	if _, err := client.boundary.runSDKPricingCatalog(context.Background(), changed, runtime, target); err == nil {
		t.Fatal("changed environment accepted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := client.boundary.runSDKPricingCatalog(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement interpreter accepted")
	}
}

func TestPricingCatalogPagesNoPartialSuccess(t *testing.T) {
	for name, body := range map[string]string{
		"loop":      "printf '%s' '{\"skus\":[],\"nextPageToken\":\"again\"}'\n",
		"warning":   "printf '%s' '{\"skus\":[]}'\nprintf '%s' 'warning' >&2\n",
		"failed":    "printf '%s' '{\"skus\":[]}'\nexit 1\n",
		"malformed": "printf '%s' '{'\n",
		"unknown":   "printf '%s' '{\"skus\":[],\"partial\":true}'\n",
		"duplicate": "printf '%s' '{\"skus\":[],\"skus\":[]}'\n",
	} {
		t.Run(name, func(t *testing.T) {
			client, runtime, request := pricingBridgeFixture(t, body)
			now := client.clock()
			pages, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now.Add(time.Minute))
			if err == nil || pages != nil {
				t.Fatal("partial evidence escaped", err)
			}
		})
	}
}

func TestPricingCatalogPagesTokenAndTimeBinding(t *testing.T) {
	body := `case "$6" in
 *'"pageToken":""'*) printf '%s' '{"skus":[],"nextPageToken":"next"}' ;;
 *'"pageToken":"next"'*) printf '%s' '{"skus":[]}' ;;
 *) exit 9 ;;
esac
`
	client, runtime, request := pricingBridgeFixture(t, body)
	now := client.clock()
	pages, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now.Add(time.Minute))
	if err != nil || len(pages) != 2 || pages[0].RequestedToken != "" || pages[1].RequestedToken != "next" || !pages[0].ObservedAt.Equal(now) {
		t.Fatal("pagination mismatch", err)
	}
	if _, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now); err == nil {
		t.Fatal("expired read dispatched")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.readPricingPages(ctx, request, runtime, pricingBridgeTarget(), now, now.Add(time.Minute)); err == nil {
		t.Fatal("canceled read accepted")
	}
	client.clock = func() time.Time { return now.Add(-time.Second) }
	if _, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now.Add(time.Minute)); err == nil {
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
	client, runtime, request := pricingBridgeFixture(t, "printf '%s' '{\"skus\":[]}'\nexec sleep 5\n")
	// The page process is bounded by the remaining evidence window, not by
	// the general read timeout the request arrived with.
	request.Timeout = time.Minute
	now := client.clock()
	pages, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now.Add(20*time.Millisecond))
	if err == nil || pages != nil {
		t.Fatal("timed-out page escaped", err)
	}
}

func TestPricingCatalogPageMayOutlastGeneralReadTimeout(t *testing.T) {
	client, runtime, request := pricingBridgeFixture(t, "sleep 1\nprintf '%s' '{\"skus\":[]}'\n")
	request.Timeout = 100 * time.Millisecond
	now := client.clock()
	pages, err := client.readPricingPages(context.Background(), request, runtime, pricingBridgeTarget(), now, now.Add(time.Minute))
	if err != nil || len(pages) != 1 {
		t.Fatal("slow page inside the evidence window refused", err)
	}
}
