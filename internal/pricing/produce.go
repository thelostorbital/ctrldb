// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const (
	// RunDiskType is the protocol-owned provisioned-disk type that every
	// disposable run instance is priced against. The manifest caps total disk
	// per instance in GiB but selects no disk type, so the estimate binds one
	// explicit, documented type instead of choosing silently per run.
	RunDiskType = "pd-balanced"

	// MaximumExactMicros mirrors the compiler's PlanV1 compatibility bound:
	// a cost above 2^53 micro-USD cannot survive a float64 round trip.
	MaximumExactMicros = int64(1 << 53)

	nanosPerMicro  = int64(1_000)
	secondsPerHour = int64(3_600)
)

var (
	ErrInvalidPricingRequest = errors.New("invalid pricing request")
	ErrUnpricedSelection     = errors.New("selection is not in the price table")
	ErrCapExceeded           = errors.New("estimate exceeds the manifest cost cap")
	ErrUnrepresentableCost   = errors.New("estimate cannot be represented losslessly")
)

// Produce builds fresh PricingEvidence for the configured harness from the
// embedded table. It is the entry point the CLI calls before bootstrap.Compile.
func Produce(
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
	now time.Time,
) (bootstrap.PricingEvidence, error) {
	table, err := EmbeddedTable()
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	return ProduceWithTable(table, configuration, preflight, now)
}

// ProduceWithTable is Produce against an explicit, already validated table.
func ProduceWithTable(
	table Table,
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
	now time.Time,
) (bootstrap.PricingEvidence, error) {
	if table.date.IsZero() || table.revision == "" {
		return bootstrap.PricingEvidence{}, invalidTable("unparsed table")
	}
	window, err := evidenceWindow(configuration, preflight, now)
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	machine, err := selectMachine(configuration, preflight)
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	machinePrice, diskPrice, err := lookupPrices(table, configuration, machine)
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	caps := configuration.Caps()
	estimate, err := estimateRunMicros(machinePrice, diskPrice, caps)
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	if estimate > caps.MaxEstimatedCostMicros() {
		return bootstrap.PricingEvidence{}, fmt.Errorf("%w: %d micro-USD over %d", ErrCapExceeded, estimate, caps.MaxEstimatedCostMicros())
	}
	evidence := bootstrap.PricingEvidence{
		MachineType: machine.Name, Region: configuration.Region(), Zone: configuration.Zone(),
		GuestCPUs: machine.GuestCPUs, MemoryMiB: machine.MemoryMiB, DiskGiB: caps.MaxDiskGiB(),
		Instances: int64(caps.MaxInstances()), LifetimeSeconds: int64(caps.MaxLifetime() / time.Second),
		EstimatedRunMicros: estimate, Currency: TableCurrency, PriceTableDate: table.wire.TableDate,
		PriceTableRevision: table.Revision(), PriceTableRegions: table.Regions(), Sources: pricingSources(table),
		Schema: bootstrap.PricingSchemaV2, ObservedAt: window.observedAt, ValidUntil: window.validUntil,
	}
	revision, err := Revision(evidence)
	if err != nil {
		return bootstrap.PricingEvidence{}, err
	}
	evidence.Revision = revision
	return evidence, nil
}

func pricingSources(table Table) []bootstrap.PricingSource {
	sources := table.Sources()
	sort.Slice(sources, func(left, right int) bool { return sources[left].ID < sources[right].ID })
	result := make([]bootstrap.PricingSource, len(sources))
	for index, source := range sources {
		result[index] = bootstrap.PricingSource{
			ID: source.ID, URL: source.URL, RetrievedAt: source.RetrievedAt, Selection: source.Selection,
		}
	}
	return result
}

// Revision recomputes the content revision the compiler verifies: the SHA-256
// of the canonical JSON encoding with the Revision field cleared.
func Revision(evidence bootstrap.PricingEvidence) (string, error) {
	evidence.Revision = ""
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return "", fmt.Errorf("%w: revision encoding", ErrInvalidPricingRequest)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

type window struct{ observedAt, validUntil time.Time }

func evidenceWindow(
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
	now time.Time,
) (window, error) {
	if now.IsZero() {
		return window{}, invalidRequest("zero time")
	}
	now = now.UTC()
	if configuration.Project() == "" || configuration.Region() == "" || configuration.Zone() == "" ||
		configuration.ManifestHash() == "" {
		return window{}, invalidRequest("harness configuration")
	}
	if preflight.Project() != configuration.Project() || preflight.Region() != configuration.Region() ||
		preflight.Zone() != configuration.Zone() {
		return window{}, invalidRequest("preflight does not describe the configured project, region, and zone")
	}
	if !preflight.Exhaustive() || !preflight.FreshAt(now) {
		return window{}, invalidRequest("preflight is not exhaustive and fresh")
	}
	validUntil := now.Add(observation.MaxEvidenceLifetime)
	if preflight.ValidUntil().Before(validUntil) {
		validUntil = preflight.ValidUntil().UTC()
	}
	if !validUntil.After(now) {
		return window{}, invalidRequest("evidence window")
	}
	return window{observedAt: now, validUntil: validUntil}, nil
}

func selectMachine(
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
) (observation.MachineType, error) {
	name := configuration.Caps().MaxMachineType()
	var selected observation.MachineType
	matches := 0
	for _, machine := range preflight.MachineTypes() {
		if machine.Name != name || machine.Zone != configuration.Zone() {
			continue
		}
		matches++
		selected = machine
	}
	if matches != 1 || selected.Deprecated || selected.GuestCPUs <= 0 || selected.MemoryMiB <= 0 {
		return observation.MachineType{}, fmt.Errorf("%w: machine type %q is not observed exactly once, non-deprecated, in the configured zone", ErrInvalidPricingRequest, name)
	}
	return selected, nil
}

func lookupPrices(
	table Table,
	configuration config.HarnessConfiguration,
	machine observation.MachineType,
) (MachinePrice, DiskPrice, error) {
	region := configuration.Region()
	machinePrice, ok := table.Machine(region, machine.Name)
	if !ok {
		return MachinePrice{}, DiskPrice{}, fmt.Errorf("%w: machine type %q in region %q", ErrUnpricedSelection, machine.Name, region)
	}
	if machinePrice.GuestCPUs != machine.GuestCPUs || machinePrice.MemoryMiB != machine.MemoryMiB {
		return MachinePrice{}, DiskPrice{}, fmt.Errorf("%w: observed shape of %q differs from the priced shape", ErrUnpricedSelection, machine.Name)
	}
	diskPrice, ok := table.Disk(region, RunDiskType, DiskScopeZonal)
	if !ok {
		return MachinePrice{}, DiskPrice{}, fmt.Errorf("%w: disk type %q (%s) in region %q", ErrUnpricedSelection, RunDiskType, DiskScopeZonal, region)
	}
	return machinePrice, diskPrice, nil
}

// estimateRunMicros prices instances × lifetime × (machine + disk) exactly in
// nano-USD and rounds up once to whole micro-USD, so the estimate never
// understates the list price.
func estimateRunMicros(machine MachinePrice, disk DiskPrice, caps config.HarnessCaps) (int64, error) {
	instances := int64(caps.MaxInstances())
	diskGiB := caps.MaxDiskGiB()
	lifetimeSeconds := int64(caps.MaxLifetime() / time.Second)
	if instances <= 0 || diskGiB <= 0 || lifetimeSeconds <= 0 || caps.MaxEstimatedCostMicros() < 0 ||
		caps.MaxLifetime()%time.Second != 0 {
		return 0, invalidRequest("caps")
	}
	perInstanceHourNanos := new(big.Int).Add(
		big.NewInt(machine.HourNanos),
		new(big.Int).Mul(big.NewInt(disk.GiBHourNanos), big.NewInt(diskGiB)),
	)
	totalNanoSeconds := new(big.Int).Mul(perInstanceHourNanos, big.NewInt(instances))
	totalNanoSeconds.Mul(totalNanoSeconds, big.NewInt(lifetimeSeconds))
	divisor := big.NewInt(secondsPerHour * nanosPerMicro)
	micros, remainder := new(big.Int).QuoRem(totalNanoSeconds, divisor, new(big.Int))
	if remainder.Sign() != 0 {
		micros.Add(micros, big.NewInt(1))
	}
	if !micros.IsInt64() || micros.Int64() > MaximumExactMicros {
		return 0, fmt.Errorf("%w: estimate exceeds %d micro-USD", ErrUnrepresentableCost, MaximumExactMicros)
	}
	value := micros.Int64()
	if !losslessMicros(value) {
		return 0, fmt.Errorf("%w: %d micro-USD", ErrUnrepresentableCost, value)
	}
	return value, nil
}

// losslessMicros mirrors the compiler's PlanV1 float64 round-trip rule.
func losslessMicros(value int64) bool {
	if value < 0 || value > MaximumExactMicros {
		return false
	}
	amount := float64(value) / 1_000_000
	return int64(math.Round(amount*1_000_000)) == value
}

func invalidRequest(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidPricingRequest, field)
}
