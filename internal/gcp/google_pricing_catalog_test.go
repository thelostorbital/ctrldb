// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func googlePricingFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cloudbilling.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.Path != "/v1/services/AAAA-BBBB-CCCC/skus" || req.URL.Query().Get("currencyCode") != "USD" || req.URL.Query().Get("pageSize") != "5000" || req.URL.Query().Get("alt") != "json" || req.URL.Query().Get("prettyPrint") != "false" || req.URL.Query().Has("$alt") || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("incorrect pricing request")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	return r, calls
}

func TestGooglePricingPagePreservesRawNamedEnums(t *testing.T) {
	raw := `{"skus":[{"name":"services/AAAA-BBBB-CCCC/skus/DDDD-EEEE-FFFF","geoTaxonomy":{"type":"REGIONAL","regions":["us-central1"]},"pricingInfo":[{"pricingExpression":{"tieredRates":[{"unitPrice":{"units":"0","nanos":1000}}]}}]}], "nextPageToken":"next+/="}`
	r, calls := googlePricingFixture(t, raw, 200)
	target := sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC", PageToken: "previous+/="}
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "cloudbilling.googleapis.com" && req.URL.Query().Get("pageToken") != target.PageToken {
			t.Fatal("page token changed")
		}
		return base.RoundTrip(req)
	})
	got, err := r.pricingPage(context.Background(), target)
	if err != nil || string(got) != raw || *calls != 1 {
		t.Fatal("raw catalog changed", err)
	}
}

func TestGooglePricingRejectsFailuresWithoutRetry(t *testing.T) {
	for _, status := range []int{302, 403, 404, 429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			r, calls := googlePricingFixture(t, `{"error":{"message":"sensitive provider text"}}`, status)
			raw, err := r.pricingPage(context.Background(), sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"})
			if err == nil || len(raw) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe failure", err)
			}
		})
	}
	for _, raw := range []string{"not json", strings.Repeat(" ", readStdoutLimit+1)} {
		r, calls := googlePricingFixture(t, raw, 200)
		got, err := r.pricingPage(context.Background(), sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"})
		if err == nil || len(got) != 0 || *calls != 1 {
			t.Fatal("accepted invalid body")
		}
	}
}

func TestGooglePricingPagesRejectCyclesAndPartialEvidence(t *testing.T) {
	for _, raw := range []string{`{"skus":[],"nextPageToken":"cycle"}`, `{"skus":[],"warning":"partial"}`, `{"skus":[],"nextPageToken":"bad\n"}`} {
		r, calls := googlePricingFixture(t, raw, 200)
		c := &ReadClient{googleIdentity: r, clock: runTestClock}
		now := runTestClock()
		pages, err := c.readPricingPages(context.Background(), runner.Request{}, sdkRuntime{}, sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"}, now, now.Add(time.Minute))
		if err == nil || len(pages) != 0 || *calls > 2 {
			t.Fatal("partial evidence accepted", err)
		}
	}
}

func TestGooglePricingIdentityAndCancellationPreventDispatch(t *testing.T) {
	for _, fault := range []string{"canceled", "identity", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			r, calls := googlePricingFixture(t, `{"skus":[]}`, 200)
			target := sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "identity":
				target.Account = "other@example.com"
			case "invalid":
				target.Service = "services/../../projects"
			}
			raw, err := r.pricingPage(ctx, target)
			if err == nil || len(raw) != 0 || *calls != 0 {
				t.Fatal("rejected identity dispatched")
			}
		})
	}
}

func TestGooglePricingInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	account, project, number := os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")
	if account == "" || project == "" || number == "" {
		t.Fatal("explicit live identity required")
	}
	r := newGoogleIdentityReader(filename)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		started := time.Now()
		response, err := base.RoundTrip(req)
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Logf("read service=%s status=%d transport_error=%t elapsed=%s", req.URL.Host, status, err != nil, time.Since(started))
		return response, err
	})
	// Match the CLI catalog lifetime. sdkCallTimeout bounds each page, not
	// the entire catalog; TestMain deliberately reduces that per-call limit.
	ctx, cancel := context.WithTimeout(context.Background(), observation.MaxPricingEvidenceLifetime)
	defer cancel()
	identity := googleIdentityTarget{Account: account, Project: project, ProjectNumber: number}
	if _, err := r.Read(ctx, identity); err != nil {
		t.Fatal("initial identity failed")
	}
	c := &ReadClient{googleIdentity: r, clock: time.Now, evidenceTTL: time.Minute, pricingTTL: observation.MaxPricingEvidenceLifetime}
	started := time.Now().UTC()
	pages, err := c.readPricingPages(ctx, runner.Request{}, sdkRuntime{}, sdkPricingCatalogTarget{Account: account, Project: project, Service: pricing.ComputeCatalogService}, started, started.Add(c.pricingLifetime()))
	if err != nil {
		t.Fatal("official pricing compatibility failed", err)
	}
	catalog, err := pricing.ParseCatalog(pricing.ComputeCatalogService, pages)
	if err != nil {
		t.Fatal("official catalog schema failed")
	}
	if _, err := catalog.SelectInfrastructure(pricing.E2Core, os.Getenv("CTRLDB_TEST_GOOGLE_REGION"), time.Now().UTC()); err != nil {
		t.Fatal("live compute price selection failed")
	}
	if _, err := r.Read(ctx, identity); err != nil {
		t.Fatal("final identity failed")
	}
	t.Logf("complete catalog pages=%d", len(pages))
}

func TestGooglePricingHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "cloudbilling.googleapis.com" || req.URL.Query().Get("alt") != "json" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad pricing HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, `{"skus":[]}`)
			}))
			defer server.Close()
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudbilling.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.pricingPage(ctx, sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS pricing read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted pricing evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("pricing HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGooglePricingBatchPreservesIdentityAndQuoteEvidence(t *testing.T) {
	for _, fault := range []string{"success", "final drift", "partial failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, request := pricingSessionFixture(t)
			request.Account = "operator@example.com"
			other := request
			other.Region = "us-east1"
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c.googleIdentity = r
			_, _, _, skus := computeTransferCostFixture(t)
			body, _ := json.Marshal(map[string]any{"skus": skus})
			base := r.base
			reads, pages := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					reads++
					if fault == "final drift" && reads == 4 {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"))), Request: req}, nil
					}
				}
				if req.URL.Host != "cloudbilling.googleapis.com" {
					return base.RoundTrip(req)
				}
				pages++
				if req.URL.Path != "/v1/"+request.Service+"/skus" {
					t.Fatal("foreign catalog")
				}
				status := 200
				if fault == "partial failure" && pages == 2 {
					status = 403
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: req}, nil
			})
			got, err := c.observePricingCatalogs(context.Background(), []PricingCatalogRequest{request, other})
			if fault != "success" {
				if err == nil || len(got) != 0 {
					t.Fatal("partial/drifted batch returned evidence")
				}
			} else {
				if err != nil || len(got) != 2 || reads != 4 || pages != 2 {
					t.Fatal("batch failed", err, reads, pages)
				}
				expected, err := pricing.ParseCatalog(request.Service, []pricing.CatalogPage{{ObservedAt: fixedClock(), Response: body}})
				if err != nil {
					t.Fatal(err)
				}
				want, _ := expected.SelectComputeInterzone(request.Region, fixedClock())
				actual, err := got[request].catalog.SelectComputeInterzone(request.Region, fixedClock())
				if err != nil || string(actual.JSON()) != string(want.JSON()) || !got[request].validUntil.Equal(fixedClock().Add(c.pricingLifetime())) {
					t.Fatal("quote evidence changed", err)
				}
			}
			for _, line := range providerCommandLog(t, sdk) {
				if strings.Contains(line, "projects describe") || strings.Contains(line, "auth list") {
					t.Fatal("legacy API fallback", line)
				}
			}
		})
	}
}

func TestGooglePricingTransportRejectsAdditionalCapabilities(t *testing.T) {
	target := sdkPricingCatalogTarget{Account: "operator@example.com", Project: "example-project", Service: "services/AAAA-BBBB-CCCC"}
	good := "https://cloudbilling.googleapis.com/v1/services/AAAA-BBBB-CCCC/skus?currencyCode=USD&pageSize=5000&%24alt=json%3Benum-encoding%3Dint"
	for _, url := range []string{
		strings.ReplaceAll(good, "cloudbilling.googleapis.com", "other.invalid"),
		strings.ReplaceAll(good, "https:", "http:"),
		strings.ReplaceAll(good, "AAAA-BBBB-CCCC", "DDDD-EEEE-FFFF"),
		good + "&startTime=2026-01-01T00%3A00%3A00Z",
		good + "&endTime=2026-02-01T00%3A00%3A00Z",
		good + "&fields=skus",
		good + "&pageSize=1",
		good + "&pageToken=foreign",
	} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googlePricingHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe pricing request dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, url, nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe pricing capability accepted")
			}
		}
	}
}
