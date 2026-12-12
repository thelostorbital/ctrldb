// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package pricing produces the fresh, revision-bound bootstrap.PricingEvidence
// that WF-TEST-01 compilation requires. It performs no I/O: every price comes
// from an embedded, source-cited list-price table, and any selection the table
// does not cover fails closed instead of being estimated.
package pricing

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	// TableSchemaV1 identifies the embedded price-table document format.
	TableSchemaV1 = "ctrldb.ctrlboard.dev/price-table/v1"
	// TableSchemaV2 adds the six separately rounded, source-bound ancillary
	// component ceilings required for a complete run estimate.
	TableSchemaV2 = "ctrldb.ctrlboard.dev/price-table/v2"
	// TableCurrency is the only currency the table and evidence may carry.
	TableCurrency = "USD"
	// StaleAfter is the IMPLEMENTATION.md stale-release threshold for the
	// embedded price table. Callers surface staleness; the compiler applies
	// its own, stricter freshness bound.
	StaleAfter = 90 * 24 * time.Hour
	// DiskScopeZonal is the only disk scope the disposable harness provisions.
	DiskScopeZonal = "zonal"
)

var (
	ErrInvalidPriceTable = errors.New("invalid price table")

	// GCP region identifiers consist of two or more lowercase alphabetic
	// segments separated by hyphens and end in a numeric ordinal.  The ordinal
	// may contain more than one digit (for example, europe-west12).
	regionPattern   = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[0-9]+$`)
	machinePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	diskTypePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	sourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	httpsPattern    = regexp.MustCompile(`^https://cloud\.google\.com/[^\s"]*$`)
	allowedTableKey = map[string]struct{}{
		"schema": {}, "tableDate": {}, "currency": {}, "sources": {}, "machines": {}, "disks": {}, "components": {},
		"id": {}, "url": {}, "retrievedAt": {}, "selection": {},
		"region": {}, "name": {}, "guestCpus": {}, "memoryMiB": {}, "hourNanos": {}, "sourceId": {},
		"type": {}, "scope": {}, "gibHourNanos": {}, "kind": {}, "amountMicros": {}, "basis": {},
	}
)

//go:embed price-table.json
var embeddedTableJSON []byte

// Source cites one official pricing page and the date it was read.
type Source struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	RetrievedAt string `json:"retrievedAt"`
	Selection   string `json:"selection"`
}

// MachinePrice is the on-demand list price of one exact predefined machine
// shape in one exact region, in nano-USD per instance hour.
type MachinePrice struct {
	Region    string `json:"region"`
	Name      string `json:"name"`
	GuestCPUs int64  `json:"guestCpus"`
	MemoryMiB int64  `json:"memoryMiB"`
	HourNanos int64  `json:"hourNanos"`
	SourceID  string `json:"sourceId"`
}

// DiskPrice is the provisioned-space list price of one disk type and scope in
// one exact region, in nano-USD per GiB hour.
type DiskPrice struct {
	Region       string `json:"region"`
	Type         string `json:"type"`
	Scope        string `json:"scope"`
	GiBHourNanos int64  `json:"gibHourNanos"`
	SourceID     string `json:"sourceId"`
}

type ComponentKind string

const (
	ComponentCloudNAT              ComponentKind = "cloud-nat"
	ComponentScheduler             ComponentKind = "scheduler"
	ComponentRun                   ComponentKind = "run"
	ComponentStorage               ComponentKind = "storage"
	ComponentLogging               ComponentKind = "logging"
	ComponentTransientVerification ComponentKind = "transient-verification"
)

var componentKinds = []ComponentKind{
	ComponentCloudNAT, ComponentScheduler, ComponentRun,
	ComponentStorage, ComponentLogging, ComponentTransientVerification,
}

// ComponentPrice is one already upward-rounded run ceiling in micro-USD. Its
// basis states the bounded usage quantity used to obtain the amount.
type ComponentPrice struct {
	Region       string        `json:"region"`
	Kind         ComponentKind `json:"kind"`
	AmountMicros int64         `json:"amountMicros"`
	Basis        string        `json:"basis"`
	SourceID     string        `json:"sourceId"`
}

type tableWire struct {
	Schema     string           `json:"schema"`
	TableDate  string           `json:"tableDate"`
	Currency   string           `json:"currency"`
	Sources    []Source         `json:"sources"`
	Machines   []MachinePrice   `json:"machines"`
	Disks      []DiskPrice      `json:"disks"`
	Components []ComponentPrice `json:"components,omitempty"`
}

// Table is an immutable, validated list-price table.
type Table struct {
	wire       tableWire
	date       time.Time
	revision   string
	machines   map[machineKey]MachinePrice
	disks      map[diskKey]DiskPrice
	components map[componentKey]ComponentPrice
}

type machineKey struct{ region, name string }

type diskKey struct{ region, diskType, scope string }
type componentKey struct {
	region string
	kind   ComponentKind
}

// EmbeddedTable parses and validates the table compiled into the binary.
func EmbeddedTable() (Table, error) {
	return ParseTable(embeddedTableJSON)
}

// ParseTable accepts only a strict, duplicate-free, self-consistent document.
func ParseTable(encoded []byte) (Table, error) {
	if len(encoded) == 0 || !json.Valid(encoded) {
		return Table{}, invalidTable("document")
	}
	if err := rejectDuplicateKeys(encoded); err != nil {
		return Table{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var wire tableWire
	if err := decoder.Decode(&wire); err != nil {
		return Table{}, invalidTable("document schema")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Table{}, invalidTable("trailing data")
	}
	return buildTable(wire, encoded)
}

func buildTable(wire tableWire, encoded []byte) (Table, error) {
	if (wire.Schema != TableSchemaV1 && wire.Schema != TableSchemaV2) || wire.Currency != TableCurrency {
		return Table{}, invalidTable("schema or currency")
	}
	date, ok := parseDate(wire.TableDate)
	if !ok {
		return Table{}, invalidTable("table date")
	}
	sources, err := indexSources(wire.Sources, date)
	if err != nil {
		return Table{}, err
	}
	machines, err := indexMachines(wire.Machines, sources)
	if err != nil {
		return Table{}, err
	}
	disks, err := indexDisks(wire.Disks, sources)
	if err != nil {
		return Table{}, err
	}
	components, err := indexComponents(wire.Schema, wire.Components, sources, machines, disks)
	if err != nil {
		return Table{}, err
	}
	digest := sha256.Sum256(encoded)
	return Table{
		wire: cloneWire(wire), date: date, revision: hex.EncodeToString(digest[:]),
		machines: machines, disks: disks, components: components,
	}, nil
}

func indexComponents(
	schema string,
	prices []ComponentPrice,
	sources map[string]struct{},
	machines map[machineKey]MachinePrice,
	disks map[diskKey]DiskPrice,
) (map[componentKey]ComponentPrice, error) {
	if schema == TableSchemaV1 {
		if len(prices) != 0 {
			return nil, invalidTable("v1 component price")
		}
		return map[componentKey]ComponentPrice{}, nil
	}
	result := make(map[componentKey]ComponentPrice, len(prices))
	for _, price := range prices {
		if !regionPattern.MatchString(price.Region) || !knownComponentKind(price.Kind) ||
			price.AmountMicros < 0 || price.AmountMicros > MaximumExactMicros ||
			price.Basis == "" || price.Basis != strings.TrimSpace(price.Basis) || len(price.Basis) > 512 ||
			strings.IndexFunc(price.Basis, unicode.IsControl) >= 0 {
			return nil, invalidTable("component price")
		}
		if _, cited := sources[price.SourceID]; !cited {
			return nil, invalidTable("component price source")
		}
		key := componentKey{region: price.Region, kind: price.Kind}
		if _, duplicate := result[key]; duplicate {
			return nil, invalidTable("duplicate component price")
		}
		result[key] = price
	}
	regions := make(map[string]struct{}, len(machines)+len(disks))
	for key := range machines {
		regions[key.region] = struct{}{}
	}
	for key := range disks {
		regions[key.region] = struct{}{}
	}
	for region := range regions {
		for _, kind := range componentKinds {
			if _, ok := result[componentKey{region: region, kind: kind}]; !ok {
				return nil, invalidTable("incomplete component region")
			}
		}
	}
	if len(result) != len(regions)*len(componentKinds) {
		return nil, invalidTable("component region without machine or disk prices")
	}
	return result, nil
}

func knownComponentKind(kind ComponentKind) bool {
	for _, expected := range componentKinds {
		if kind == expected {
			return true
		}
	}
	return false
}

func indexSources(sources []Source, tableDate time.Time) (map[string]struct{}, error) {
	if len(sources) == 0 {
		return nil, invalidTable("sources")
	}
	seen := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		retrieved, ok := parseDate(source.RetrievedAt)
		if !sourceIDPattern.MatchString(source.ID) || !httpsPattern.MatchString(source.URL) ||
			source.Selection == "" || source.Selection != strings.TrimSpace(source.Selection) ||
			len(source.Selection) > 512 || strings.IndexFunc(source.Selection, unicode.IsControl) >= 0 ||
			!ok || !retrieved.Equal(tableDate) {
			return nil, invalidTable("source citation")
		}
		if _, duplicate := seen[source.ID]; duplicate {
			return nil, invalidTable("duplicate source")
		}
		seen[source.ID] = struct{}{}
	}
	return seen, nil
}

func indexMachines(prices []MachinePrice, sources map[string]struct{}) (map[machineKey]MachinePrice, error) {
	result := make(map[machineKey]MachinePrice, len(prices))
	for _, price := range prices {
		if !regionPattern.MatchString(price.Region) || !machinePattern.MatchString(price.Name) ||
			price.GuestCPUs <= 0 || price.MemoryMiB <= 0 || price.HourNanos <= 0 {
			return nil, invalidTable("machine price")
		}
		if _, cited := sources[price.SourceID]; !cited {
			return nil, invalidTable("machine price source")
		}
		key := machineKey{region: price.Region, name: price.Name}
		if _, duplicate := result[key]; duplicate {
			return nil, invalidTable("duplicate machine price")
		}
		result[key] = price
	}
	return result, nil
}

func indexDisks(prices []DiskPrice, sources map[string]struct{}) (map[diskKey]DiskPrice, error) {
	result := make(map[diskKey]DiskPrice, len(prices))
	for _, price := range prices {
		if !regionPattern.MatchString(price.Region) || !diskTypePattern.MatchString(price.Type) ||
			price.Scope != DiskScopeZonal || price.GiBHourNanos <= 0 {
			return nil, invalidTable("disk price")
		}
		if _, cited := sources[price.SourceID]; !cited {
			return nil, invalidTable("disk price source")
		}
		key := diskKey{region: price.Region, diskType: price.Type, scope: price.Scope}
		if _, duplicate := result[key]; duplicate {
			return nil, invalidTable("duplicate disk price")
		}
		result[key] = price
	}
	return result, nil
}

// Date is the table's UTC list-price date.
func (table Table) Date() time.Time { return table.date }

// DateString is the table date exactly as bound into evidence.
func (table Table) DateString() string { return table.wire.TableDate }

// Revision is the SHA-256 of the exact table bytes.
func (table Table) Revision() string { return table.revision }

// Currency is always USD for a valid table.
func (table Table) Currency() string { return table.wire.Currency }

// Sources returns detached copies of every cited pricing page.
func (table Table) Sources() []Source { return append([]Source(nil), table.wire.Sources...) }

// Regions returns the canonical, duplicate-free set covered by any price in
// the exact table bytes.
func (table Table) Regions() []string {
	seen := make(map[string]struct{}, len(table.machines)+len(table.disks))
	for key := range table.machines {
		seen[key.region] = struct{}{}
	}
	for key := range table.disks {
		seen[key.region] = struct{}{}
	}
	regions := make([]string, 0, len(seen))
	for region := range seen {
		regions = append(regions, region)
	}
	sort.Strings(regions)
	return regions
}

// Machines returns detached copies of every priced machine shape.
func (table Table) Machines() []MachinePrice {
	return append([]MachinePrice(nil), table.wire.Machines...)
}

// Disks returns detached copies of every priced disk type.
func (table Table) Disks() []DiskPrice { return append([]DiskPrice(nil), table.wire.Disks...) }

// Components returns detached ancillary price rows.
func (table Table) Components() []ComponentPrice {
	return append([]ComponentPrice(nil), table.wire.Components...)
}

// Stale reports whether the table is older than StaleAfter at the given
// instant. A zero table is always stale.
func (table Table) Stale(now time.Time) bool {
	if table.date.IsZero() {
		return true
	}
	return now.Sub(table.date) > StaleAfter
}

// Age is how long ago the table date was at the given instant.
func (table Table) Age(now time.Time) time.Duration { return now.Sub(table.date) }

// Machine returns the exact priced shape for a region and machine-type name.
func (table Table) Machine(region, name string) (MachinePrice, bool) {
	price, ok := table.machines[machineKey{region: region, name: name}]
	return price, ok
}

// Disk returns the exact priced disk type for a region and scope.
func (table Table) Disk(region, diskType, scope string) (DiskPrice, bool) {
	price, ok := table.disks[diskKey{region: region, diskType: diskType, scope: scope}]
	return price, ok
}

func (table Table) component(region string, kind ComponentKind) (ComponentPrice, bool) {
	price, ok := table.components[componentKey{region: region, kind: kind}]
	return price, ok
}

func cloneWire(wire tableWire) tableWire {
	wire.Sources = append([]Source(nil), wire.Sources...)
	wire.Machines = append([]MachinePrice(nil), wire.Machines...)
	wire.Disks = append([]DiskPrice(nil), wire.Disks...)
	wire.Components = append([]ComponentPrice(nil), wire.Components...)
	return wire
}

func parseDate(value string) (time.Time, bool) {
	parsed, err := time.Parse(time.DateOnly, value)
	if err != nil || parsed.Format(time.DateOnly) != value {
		return time.Time{}, false
	}
	return parsed, true
}

func rejectDuplicateKeys(encoded []byte) error {
	return rejectDuplicateKeysForFields(encoded, allowedTableKey)
}

func rejectDuplicateKeysForFields(encoded []byte, fields map[string]struct{}) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if err := consumeUniqueValue(decoder, fields); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return invalidTable("trailing data")
	}
	return nil
}

func consumeUniqueValue(decoder *json.Decoder, fields map[string]struct{}) error {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return invalidTable("malformed or null JSON")
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		if err := consumeUniqueObject(decoder, fields); err != nil {
			return err
		}
	case '[':
		for decoder.More() {
			if err := consumeUniqueValue(decoder, fields); err != nil {
				return err
			}
		}
	default:
		return invalidTable("JSON delimiter")
	}
	if _, err := decoder.Token(); err != nil {
		return invalidTable("malformed JSON")
	}
	return nil
}

func consumeUniqueObject(decoder *json.Decoder, fields map[string]struct{}) error {
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return invalidTable("object key")
		}
		if _, allowed := fields[key]; !allowed {
			return invalidTable("unknown or case-folded field")
		}
		if _, exists := seen[key]; exists {
			return invalidTable("duplicate field")
		}
		seen[key] = struct{}{}
		if err := consumeUniqueValue(decoder, fields); err != nil {
			return err
		}
	}
	return nil
}

func invalidTable(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidPriceTable, field)
}
