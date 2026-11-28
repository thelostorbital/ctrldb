// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

// Parse newly observed synthetic provider pages; never extend the timestamps
// of old opaque catalog objects. Duplicate sample SKU IDs are given unique
// fictional IDs when combining the existing independent component fixtures.
// NAT retains the published product IDs required by its exact selector.
func refreshedCostPages(t *testing.T, parts DeploymentCostComponents) map[string]json.RawMessage {
	t.Helper()
	groups := map[string]map[string]json.RawMessage{}
	for _, q := range parts.quotes() {
		r := q.catalog.request
		if groups[r.Service] == nil {
			groups[r.Service] = map[string]json.RawMessage{}
		}
		var sku map[string]json.RawMessage
		if json.Unmarshal(q.quote.JSON(), &sku) != nil {
			t.Fatal("quote fixture")
		}
		if r.Service != pricing.NetworkingCatalogService {
			delete(sku, "name")
			delete(sku, "skuId")
		}
		raw, _ := json.Marshal(sku)
		groups[r.Service][string(raw)] = raw
	}
	result := map[string]json.RawMessage{}
	for service, values := range groups {
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		rows := []json.RawMessage{}
		for i, key := range keys {
			var sku map[string]json.RawMessage
			_ = json.Unmarshal(values[key], &sku)
			id := fmt.Sprintf("0000-0000-%04X", i+1)
			if service != pricing.NetworkingCatalogService {
				sku["name"], _ = json.Marshal(service + "/skus/" + id)
				sku["skuId"], _ = json.Marshal(id)
			}
			raw, _ := json.Marshal(sku)
			rows = append(rows, raw)
		}
		raw, _ := json.Marshal(map[string]any{"skus": rows})
		result[service] = raw
	}
	return result
}

func refreshedCostCatalogs(t *testing.T, parts DeploymentCostComponents, at time.Time) map[PricingCatalogRequest]PricingCatalog {
	t.Helper()
	pages := refreshedCostPages(t, parts)
	result := map[PricingCatalogRequest]PricingCatalog{}
	for _, q := range parts.quotes() {
		r := q.catalog.request
		if _, ok := result[r]; ok {
			continue
		}
		parsed, err := pricing.ParseCatalog(r.Service, []pricing.CatalogPage{{ObservedAt: at, Response: pages[r.Service]}})
		if err != nil {
			t.Fatal("fresh provider page", err)
		}
		result[r] = PricingCatalog{catalog: parsed, request: r, projectNumber: q.catalog.projectNumber, observedAt: at, validUntil: at.Add(time.Minute)}
	}
	return result
}

func TestDeploymentRepricingRequiresNewPricesAndFreshExactShape(t *testing.T) {
	p, old, _, at := deploymentCostPartsFixture(t, 2592000)
	cost, err := old.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	review, _ := p.Review(at)
	approval, err := control.PrepareDeploymentCostApproval(p, "op-1111111111111111", review.Account, review.Project, review.DocumentSHA256, cost, backupHash(cost), at)
	if err != nil {
		t.Fatal(err)
	}
	now := at.Add(6 * time.Minute)
	if !approval.ValidAt(now) || old.Infrastructure.inventory.FreshAt(now) {
		t.Fatal("fixture must outlive old inventory within original approval")
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	c.clock = func() time.Time { return now }
	c.evidenceTTL = time.Minute
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_machine-types_list", `[{"name":"e2-standard-2","zone":"us-central1-a","guestCpus":2,"memoryMb":8192,"isSharedCpu":false,"selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2"}]`, 0)
	shape, err := c.observeDeploymentPricingShape(context.Background(), p, old.Infrastructure, now.Add(time.Minute))
	if err != nil {
		t.Fatal("current shape", err)
	}
	catalogs := refreshedCostCatalogs(t, old, now)
	fresh, err := repriceDeploymentCost(p, old, shape, catalogs, 2592000, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal("reprice", err)
	}
	if _, err := fresh.ReviewApproval(approval, 2592000, now); err != nil {
		t.Fatal("fresh same-workload prices rejected", err)
	}
	if old.Infrastructure.FreshFor(p, now) || !fresh.Infrastructure.FreshFor(p, now) || fresh.Infrastructure.inventory.FreshAt(now) {
		t.Fatal("repricing fabricated inventory freshness")
	}
	if _, err := old.ReviewApproval(approval, 2592000, now); err == nil {
		t.Fatal("old observations became fresh")
	}
	if _, err := fresh.ReviewApproval(approval, 2592000, now.Add(time.Minute)); err == nil {
		t.Fatal("new quote expiry extended")
	}
	for _, fault := range []string{"stale-shape", "changed-shape", "foreign-project", "missing-catalog", "changed-usage"} {
		t.Run(fault, func(t *testing.T) {
			basis := *shape
			inputs := old
			prices := map[PricingCatalogRequest]PricingCatalog{}
			for r, c := range catalogs {
				prices[r] = c
			}
			switch fault {
			case "stale-shape":
				basis.validUntil = now
			case "changed-shape":
				basis.machine.MemoryMiB++
			case "foreign-project":
				basis.common.projectNumber = "987654321"
			case "missing-catalog":
				for r := range prices {
					delete(prices, r)
					break
				}
			case "changed-usage":
				inputs.Internet.outboundBytes++
			}
			changed, err := repriceDeploymentCost(p, inputs, &basis, prices, 2592000, now, now.Add(time.Minute))
			if err == nil {
				_, err = changed.ReviewApproval(approval, 2592000, now)
			}
			if err == nil {
				t.Fatal("invalid refreshed prices admitted")
			}
		})
	}
}

func TestDeploymentPriceRefreshGateThroughSDK(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Review(at)
	guard := deletionGuardFixture(t)
	a, err := control.PrepareDeploymentStorageApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, cost, backupHash(cost), control.DeploymentStorageConsent{GuardPolicy: guard.Original, GuardSHA256: backupHash(guard.Original), RetainBootstrapBuckets: true, TrustGuardAdministrators: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"same-price", "lower-price", "higher-price", "price-read-failed", "wrong-project", "journal-tamper", "deadline-tamper", "expired-approval", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			now := at
			c.clock = func() time.Time { return now }
			if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			scriptResponse(t, sdk, "compute_machine-types_list", `[{"name":"e2-standard-2","zone":"us-central1-a","guestCpus":2,"memoryMb":8192,"isSharedCpu":false,"selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2"}]`, 0)
			state := storageFactorySDKState{PricingPages: refreshedCostPages(t, parts), Fault: fault}
			if fault == "higher-price" || fault == "lower-price" {
				for service, raw := range state.PricingPages {
					var wire map[string]any
					if json.Unmarshal(raw, &wire) != nil {
						t.Fatal("prices")
					}
					for _, row := range wire["skus"].([]any) {
						sku := row.(map[string]any)
						for _, info := range sku["pricingInfo"].([]any) {
							expression := info.(map[string]any)["pricingExpression"].(map[string]any)
							for _, tier := range expression["tieredRates"].([]any) {
								price := tier.(map[string]any)["unitPrice"].(map[string]any)
								price["units"], price["nanos"] = "0", 0
								if fault == "higher-price" {
									price["units"] = "1000"
								}
							}
						}
					}
					state.PricingPages[service], _ = json.Marshal(wire)
				}
			}
			providerPath := filepath.Join(t.TempDir(), "provider.json")
			if err := os.WriteFile(providerPath, marshalAuditCustody(t, state), 0600); err != nil {
				t.Fatal(err)
			}
			installStorageFactorySDK(t, c, sdk, providerPath)
			local, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(local, 0700); err != nil {
				t.Fatal(err)
			}
			directory, err := control.NewStateDirectory(local)
			if err != nil {
				t.Fatal(err)
			}
			g, err := newApprovedDeploymentStorageGate(c, a, parts, 2592000, directory)
			if err != nil {
				t.Fatal(err)
			}
			initial := bytes.Clone(g.journal.records["review"].data)
			estimate := g.estimate
			// Carry the original command's now-expired catalog-cache context. Refresh
			// must request new provider observations instead of reusing that cache.
			cached, err := c.ReusePricingCatalogs(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(cached)
			defer cancel()
			now = at.Add(6 * time.Minute)
			switch fault {
			case "wrong-project":
				scriptResponse(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`, 0)
			case "journal-tamper":
				if err := os.WriteFile(g.journal.path("review"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "deadline-tamper":
				g.until = now.Add(time.Hour)
			case "expired-approval":
				now = a.ValidUntil()
			case "canceled":
				cancel()
			}
			refreshed, err := g.refreshPrices(ctx, a, false)
			success := fault == "same-price" || fault == "lower-price"
			if success != (err == nil) || success != refreshed {
				t.Fatal("refresh outcome", fault, refreshed, err)
			}
			raw, err := os.ReadFile(providerPath)
			if err != nil || json.Unmarshal(raw, &state) != nil {
				t.Fatal("provider evidence", err)
			}
			if len(state.Events) != 0 {
				t.Fatal("pricing mutated provider resources", state.Events)
			}
			if !bytes.Equal(g.journal.records["review"].data, initial) || g.estimate != estimate {
				t.Fatal("refresh rewrote original approval or estimate")
			}
			if success {
				if state.PricingReads == 0 || g.priceSequence != 1 || g.priceRecord != "prices-1" || !g.current(ctx, a) || g.parts.Infrastructure.inventory.FreshAt(now) {
					t.Fatal("refresh missing fresh reads or original inventory retained as fresh")
				}
				var record struct {
					PreviousRecord, PreviousSHA256 string
					FreshCost                      struct {
						Forecast struct{ SubtotalMicros int64 }
					}
				}
				if json.Unmarshal(g.journal.records["prices-1"].data, &record) != nil || record.PreviousRecord != "review" || record.PreviousSHA256 != backupHash(initial) {
					t.Fatal("refresh journal lost original predecessor")
				}
				if fault == "lower-price" && record.FreshCost.Forecast.SubtotalMicros >= estimate {
					t.Fatal("lower price was not reflected")
				}
				count := state.PricingReads
				previousUntil := g.until
				now = now.Add(time.Second)
				first := bytes.Clone(g.journal.records["prices-1"].data)
				if refreshed, err := g.refreshPrices(ctx, a, true); err != nil || !refreshed {
					t.Fatal("new stage reused an aging price window", err)
				}
				raw, _ = os.ReadFile(providerPath)
				if json.Unmarshal(raw, &state) != nil || state.PricingReads <= count || g.priceSequence != 2 || g.priceRecord != "prices-2" || !g.until.After(previousUntil) || !bytes.Equal(first, g.journal.records["prices-1"].data) {
					t.Fatal("new stage did not retain and replace its price evidence")
				}
				if json.Unmarshal(g.journal.records["prices-2"].data, &record) != nil || record.PreviousRecord != "prices-1" || record.PreviousSHA256 != backupHash(first) {
					t.Fatal("new stage price record lost its predecessor")
				}
				count, admittedUntil := state.PricingReads, g.until
				now = now.Add(time.Second)
				if !g.current(ctx, a) || g.until != admittedUntil || g.priceSequence != 2 {
					t.Fatal("in-progress check changed the admitted price window")
				}
				raw, _ = os.ReadFile(providerPath)
				if json.Unmarshal(raw, &state) != nil || state.PricingReads != count {
					t.Fatal("in-progress check reread pricing")
				}
			} else if !g.failed || g.priceSequence != 0 || g.current(context.Background(), a) {
				t.Fatal("failed refresh left a reusable gate")
			}
		})
	}
}
