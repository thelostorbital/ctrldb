// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var catalogServicePattern = regexp.MustCompile(`^services/[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$`)

type sdkPricingCatalogTarget struct {
	Account   string `json:"account"`
	Project   string `json:"project"`
	Service   string `json:"service"`
	PageToken string `json:"pageToken"`
}

func (target sdkPricingCatalogTarget) valid() bool {
	return accountPattern.MatchString(target.Account) && runProjectPattern.MatchString(target.Project) &&
		catalogServicePattern.MatchString(target.Service) && len(target.PageToken) <= 4096 && strings.IndexFunc(target.PageToken, unicode.IsControl) < 0
}

// PricingCatalogRequest explicitly scopes the credentials, destination region
// and public service catalog. It never selects a billing account or enables APIs.
type PricingCatalogRequest struct {
	Account string `json:"account"`
	Project string `json:"project"`
	Region  string `json:"region"`
	Service string `json:"service"`
}

// PricingCatalog can only be constructed by a successful complete provider
// observation. Select retains that observation's original expiry.
type PricingCatalog struct {
	catalog                pricing.Catalog
	request                PricingCatalogRequest
	projectNumber          string
	observedAt, validUntil time.Time
}

func (catalog PricingCatalog) FreshAt(at time.Time) bool {
	return catalog.projectNumber != "" && !at.IsZero() && !at.Before(catalog.observedAt) && at.Before(catalog.validUntil)
}

// PricingQuote carries the exact provider rate and its credential/region scope.
// It is not a complete deployment forecast or mutation approval.
type PricingQuote struct {
	quote   pricing.CatalogQuote
	catalog PricingCatalog
}

func (catalog PricingCatalog) Select(name string, category pricing.CatalogCategory, at time.Time) (PricingQuote, error) {
	if !catalog.FreshAt(at) {
		return PricingQuote{}, catalogReadError(ReadFailureInvalid)
	}
	quote, err := catalog.catalog.Select(name, catalog.request.Region, category, at)
	if err != nil {
		return PricingQuote{}, catalogReadError(ReadFailureSchema)
	}
	return PricingQuote{quote: quote, catalog: catalog}, nil
}

// SelectInfrastructure binds a supported compute/disk product to this live
// catalog's region and original observation deadline.
func (catalog PricingCatalog) SelectInfrastructure(product pricing.InfrastructureProduct, at time.Time) (PricingQuote, error) {
	if !catalog.FreshAt(at) || catalog.request.Service != pricing.ComputeCatalogService {
		return PricingQuote{}, catalogReadError(ReadFailureInvalid)
	}
	quote, err := catalog.catalog.SelectInfrastructure(product, catalog.request.Region, at)
	if err != nil {
		return PricingQuote{}, catalogReadError(ReadFailureSchema)
	}
	return PricingQuote{quote: quote, catalog: catalog}, nil
}

func (quote PricingQuote) FreshAt(at time.Time) bool {
	return quote.quote.SKUName() != "" && quote.catalog.FreshAt(at)
}
func (quote PricingQuote) ConservativeMicros(quantity json.Number, unit string, at time.Time) (int64, error) {
	if !quote.FreshAt(at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return quote.quote.ConservativeMicros(quantity, unit)
}
func (quote PricingQuote) JSON() []byte {
	if quote.quote.SKUName() == "" {
		return nil
	}
	// Marshal RawMessage with the same escaping policy as the enclosing receipt.
	// Compact alone would hash different bytes when a description contains < or &.
	compact, err := json.Marshal(json.RawMessage(quote.quote.JSON()))
	if err != nil {
		return nil
	}
	hash := sha256.Sum256(compact)
	data, _ := json.Marshal(struct {
		Schema        string                `json:"schema"`
		Scope         PricingCatalogRequest `json:"scope"`
		ProjectNumber string                `json:"projectNumber"`
		ObservedAt    time.Time             `json:"observedAt"`
		ValidUntil    time.Time             `json:"validUntil"`
		SKU           json.RawMessage       `json:"sku"`
		SKURevision   string                `json:"skuRevision"`
	}{"ctrldb.ctrlboard.dev/provider-pricing-quote/v1", quote.catalog.request, quote.catalog.projectNumber,
		quote.catalog.observedAt, quote.catalog.validUntil, compact, hex.EncodeToString(hash[:])})
	return data
}

// ObservePricingCatalog performs current credential checks
// and complete latest-price USD pagination. Any warning, malformed
// page, repeated token, expiry, cancellation or identity drift discards the
// entire observation. An explicit ReusePricingCatalogs context may reuse the
// same fresh observation with its original scope and expiry; other contexts
// always perform a new read. No partial catalog or mutation is exposed.
func (client *ReadClient) ObservePricingCatalog(ctx context.Context, request PricingCatalogRequest) (PricingCatalog, error) {
	if ctx != nil {
		if session, ok := ctx.Value(pricingCatalogSessionKey{}).(*pricingCatalogSession); ok {
			return session.observe(ctx, client, request)
		}
	}
	return client.observePricingCatalog(ctx, request)
}

func (client *ReadClient) observePricingCatalog(ctx context.Context, request PricingCatalogRequest) (PricingCatalog, error) {
	catalogs, err := client.observePricingCatalogs(ctx, []PricingCatalogRequest{request})
	if err != nil {
		return PricingCatalog{}, err
	}
	return catalogs[request], nil
}

// observePricingCatalogs reads distinct catalogs of one account and project
// between a single pair of identity checks.
// Pages are read sequentially. Every catalog shares the batch start as its
// evidence origin, so the batch expires as one observation; any failure
// discards all of it.
func (client *ReadClient) observePricingCatalogs(ctx context.Context, requests []PricingCatalogRequest) (map[PricingCatalogRequest]PricingCatalog, error) {
	invalid := func() (map[PricingCatalogRequest]PricingCatalog, error) {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	if client == nil || client.clock == nil || client.boundary == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || len(requests) == 0 || len(requests) > 16 {
		return invalid()
	}
	seen := map[PricingCatalogRequest]bool{}
	for _, request := range requests {
		target := sdkPricingCatalogTarget{Account: request.Account, Project: request.Project, Service: request.Service}
		if seen[request] || !target.valid() || !runRegionPattern.MatchString(request.Region) || request.Account != requests[0].Account || request.Project != requests[0].Project {
			return invalid()
		}
		seen[request] = true
	}
	started := client.clock().UTC()
	until := started.Add(client.pricingLifetime())
	if started.IsZero() {
		return invalid()
	}
	common, err := client.readIdentity(ctx, commandContext{account: requests[0].Account, project: requests[0].Project, region: requests[0].Region})
	if err != nil {
		return nil, err
	}
	processRequest := runner.Request{Executable: client.executable, Environment: append([]runner.EnvironmentVariable(nil), client.environment...), Timeout: client.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	parsed := make(map[PricingCatalogRequest]pricing.Catalog, len(requests))
	var last time.Time
	for _, request := range requests {
		target := sdkPricingCatalogTarget{Account: request.Account, Project: request.Project, Service: request.Service}
		catalog, observed, err := client.readPricingCatalog(ctx, processRequest, target, started, until)
		if err != nil {
			return nil, err
		}
		parsed[request] = catalog
		last = observed
	}
	final, err := client.readIdentity(ctx, common)
	if err != nil {
		return nil, err
	}
	ended := client.clock().UTC()
	if ctx.Err() != nil || ended.Before(last) || !ended.Before(until) || final.projectNumber != common.projectNumber {
		return nil, catalogReadError(ReadFailureIdentity)
	}
	catalogs := make(map[PricingCatalogRequest]PricingCatalog, len(requests))
	for request, catalog := range parsed {
		catalogs[request] = PricingCatalog{catalog: catalog, request: request, projectNumber: common.projectNumber, observedAt: ended, validUntil: until}
	}
	return catalogs, nil
}

// pricingCatalogReads is how many complete reads one catalog observation may
// make, and pricingCatalogRereadWait the pause before each repeat. Google
// publishes a new daily price list (effective 08:00 UTC) gradually: on live
// attempt 125 (11 Dec 2026, about 12:30 UTC) one complete read returned eight
// SKUs on both sides of a page boundary with different effectiveTime values,
// and a read two minutes later had no duplicates. Each read is still parsed in
// full and alone; pages from different reads are never combined.
const pricingCatalogReads = 3

var pricingCatalogRereadWait = 20 * time.Second

// readPricingCatalog reads and parses one complete catalog, repeating the
// whole read when the pages do not form one valid catalog. It returns the
// catalog and the observation time of its last page.
func (client *ReadClient) readPricingCatalog(ctx context.Context, request runner.Request, target sdkPricingCatalogTarget, started, until time.Time) (pricing.Catalog, time.Time, error) {
	for read := 1; ; read++ {
		pages, err := client.readPricingPages(ctx, request, target, started, until)
		if err != nil {
			return pricing.Catalog{}, time.Time{}, err
		}
		catalog, err := pricing.ParseCatalog(target.Service, pages)
		if err == nil {
			return catalog, pages[len(pages)-1].ObservedAt, nil
		}
		if read >= pricingCatalogReads || !client.clock().UTC().Add(pricingCatalogRereadWait).Before(until) {
			return pricing.Catalog{}, time.Time{}, catalogReadError(ReadFailureSchema)
		}
		timer := time.NewTimer(pricingCatalogRereadWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return pricing.Catalog{}, time.Time{}, catalogReadError(ReadFailureInvalid)
		case <-timer.C:
		}
	}
}

func (client *ReadClient) readPricingPages(ctx context.Context, request runner.Request, target sdkPricingCatalogTarget, started, until time.Time) ([]pricing.CatalogPage, error) {
	pages := []pricing.CatalogPage{}
	seen := map[string]bool{}
	total := 0
	previous := started
	for range 128 {
		at := client.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(until) {
			return nil, catalogReadError(ReadFailureInvalid)
		}
		previous = at
		// Catalog pages are multi-megabyte; one page may outlast the general
		// read cap, but never the evidence window of the whole observation.
		request.Timeout = min(sdkCallTimeout, until.Sub(at))
		var result runner.Result
		var err error
		bounded, cancel := context.WithTimeout(ctx, request.Timeout)
		result.Stdout, err = client.googleIdentity.pricingPage(bounded, target)
		cancel()

		if err != nil || result.Stderr.String() != "" {
			return nil, catalogReadError(ReadFailureProcess)
		}
		total += len(result.Stdout)
		if total > 128<<20 {
			return nil, catalogReadError(ReadFailureSchema)
		}
		var wire struct {
			SKUs json.RawMessage `json:"skus"`
			Next string          `json:"nextPageToken"`
		}
		if decodeVersionJSON(result.Stdout, &wire) != nil {
			return nil, catalogReadError(ReadFailureSchema)
		}
		pages = append(pages, pricing.CatalogPage{RequestedToken: target.PageToken, ObservedAt: at, Response: result.Stdout})
		if wire.Next == "" {
			return pages, nil
		}
		if seen[wire.Next] {
			return nil, catalogReadError(ReadFailureSchema)
		}
		seen[wire.Next] = true
		target.PageToken = wire.Next
	}
	return nil, catalogReadError(ReadFailureSchema)
}

func catalogReadError(kind ReadFailureKind) error {
	return &ReadError{kind: kind, source: "pricing catalog"}
}
