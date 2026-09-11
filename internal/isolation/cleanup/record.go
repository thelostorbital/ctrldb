// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

const (
	WipeRecordSchemaV1     = "ctrldb.ctrlboard.dev/test-wipe/v1"
	DeletionRecordSchemaV1 = "ctrldb.ctrlboard.dev/test-wipe-deletion/v1"
)

var ErrInvalidWipeRecord = errors.New("invalid test wipe record")

// DeletionStatus is the closed lifecycle of one recorded deletion.
type DeletionStatus string

const (
	DeletionIssued  DeletionStatus = "issued"
	DeletionDeleted DeletionStatus = "deleted"
	DeletionFailed  DeletionStatus = "failed"
)

// PlannedDeletionV1 is the durable, seal-free projection of one deletion.
type PlannedDeletionV1 struct {
	Sequence            int                         `json:"sequence"`
	Capability          isolation.CleanupCapability `json:"capability"`
	Project             string                      `json:"project"`
	Scope               isolation.ResourceScope     `json:"scope"`
	Location            string                      `json:"location"`
	Name                string                      `json:"name"`
	ProviderID          string                      `json:"providerId"`
	ObservationRevision string                      `json:"observationRevision"`
	RunID               string                      `json:"runId"`
	CreatedAt           time.Time                   `json:"createdAt"`
	ExpiredAt           time.Time                   `json:"expiredAt"`
	KeepDisks           bool                        `json:"keepDisks"`
	Attempt             uint32                      `json:"attempt"`
}

// RecordedResourceV1 is one non-deleted resource the wipe accounted for.
type RecordedResourceV1 struct {
	Capability isolation.CleanupCapability `json:"capability,omitempty"`
	Project    string                      `json:"project"`
	Scope      isolation.ResourceScope     `json:"scope"`
	Location   string                      `json:"location"`
	Name       string                      `json:"name"`
	Reason     string                      `json:"reason,omitempty"`
	ExpiresAt  *time.Time                  `json:"expiresAt,omitempty"`
	BlockedBy  []string                    `json:"blockedBy,omitempty"`
}

// WipeRecordV1 is the canonical `test/wipe/<date>.json` document written
// before any deletion is issued. It contains no credentials, provider output,
// or free text.
type WipeRecordV1 struct {
	SchemaVersion          string               `json:"schemaVersion"`
	Mode                   string               `json:"mode"`
	ProjectID              string               `json:"projectId"`
	RunNumber              uint64               `json:"runNumber"`
	HarnessIntegritySHA256 string               `json:"harnessIntegritySha256"`
	BootstrapPhase         string               `json:"bootstrapPhase"`
	TestUsability          string               `json:"testUsability"`
	Disposition            Disposition          `json:"disposition"`
	InventoryRevision      string               `json:"inventoryRevision"`
	InventoryValidUntil    time.Time            `json:"inventoryValidUntil"`
	PlannedAt              time.Time            `json:"plannedAt"`
	MaxLifetimeSeconds     int64                `json:"maxLifetimeSeconds"`
	IgnoredForeign         int                  `json:"ignoredForeign"`
	Deletions              []PlannedDeletionV1  `json:"deletions"`
	Retained               []RecordedResourceV1 `json:"retained"`
	Deferred               []RecordedResourceV1 `json:"deferred"`
	Protected              []RecordedResourceV1 `json:"protected"`
	IntegritySHA256        string               `json:"integritySha256"`
}

// DeletionRecordV1 is written immediately before a deletion is issued and
// again with its outcome. The pre-issue record makes a crash between record
// and provider call visible to the next run.
type DeletionRecordV1 struct {
	SchemaVersion       string                     `json:"schemaVersion"`
	PlanIntegrity       string                     `json:"planIntegritySha256"`
	Deletion            PlannedDeletionV1          `json:"deletion"`
	Status              DeletionStatus             `json:"status"`
	MutationObservation domain.MutationObservation `json:"mutationObservation"`
	IssuedAt            time.Time                  `json:"issuedAt"`
	CompletedAt         *time.Time                 `json:"completedAt,omitempty"`
	Failure             redact.Text                `json:"failure"`
	IntegritySHA256     string                     `json:"integritySha256"`
}

// Record returns the canonical durable record for a sealed plan.
func (plan WipePlan) Record() (WipeRecordV1, error) {
	if !plan.Sealed() {
		return WipeRecordV1{}, inputError("plan", "is not a sealed wipe plan")
	}
	record := planRecord(plan)
	fingerprint, err := canonicalFingerprint(record)
	if err != nil {
		return WipeRecordV1{}, err
	}
	record.IntegritySHA256 = fingerprint
	return record, nil
}

// CanonicalJSON returns the deterministic encoding of a complete record.
func (record WipeRecordV1) CanonicalJSON() ([]byte, error) {
	if record.SchemaVersion != WipeRecordSchemaV1 || !sha256Pattern.MatchString(record.IntegritySHA256) || validateWipeRecord(record) != nil {
		return nil, ErrInvalidWipeRecord
	}
	check := record
	check.IntegritySHA256 = ""
	fingerprint, err := canonicalFingerprint(check)
	if err != nil || fingerprint != record.IntegritySHA256 {
		return nil, ErrInvalidWipeRecord
	}
	return json.Marshal(record)
}

// ParseWipeRecordV1 strictly decodes one canonical record and verifies its
// integrity. Unknown fields, trailing data, and tampering fail closed.
func ParseWipeRecordV1(input []byte) (WipeRecordV1, error) {
	var record WipeRecordV1
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return WipeRecordV1{}, ErrInvalidWipeRecord
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return WipeRecordV1{}, ErrInvalidWipeRecord
	}
	canonical, err := record.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, input) {
		return WipeRecordV1{}, ErrInvalidWipeRecord
	}
	return record, nil
}

// CanonicalJSON returns the deterministic encoding of a complete deletion
// record and verifies that its integrity seal still binds every field.
func (record DeletionRecordV1) CanonicalJSON() ([]byte, error) {
	if record.SchemaVersion != DeletionRecordSchemaV1 || !sha256Pattern.MatchString(record.IntegritySHA256) ||
		validateDeletionRecord(record) != nil {
		return nil, ErrInvalidWipeRecord
	}
	check := record
	check.IntegritySHA256 = ""
	sealed, err := sealDeletionRecord(check)
	if err != nil || sealed.IntegritySHA256 != record.IntegritySHA256 {
		return nil, ErrInvalidWipeRecord
	}
	return json.Marshal(record)
}

func validateDeletionRecord(record DeletionRecordV1) error {
	if !sha256Pattern.MatchString(record.PlanIntegrity) || record.Deletion.Sequence <= 0 || record.Deletion.Attempt == 0 ||
		validateUTCTimestamp(record.IssuedAt) != nil {
		return ErrInvalidWipeRecord
	}
	switch record.Status {
	case DeletionIssued:
		if record.CompletedAt != nil || record.MutationObservation != domain.MutationNotOccurred || record.Failure.String() != "" {
			return ErrInvalidWipeRecord
		}
	case DeletionDeleted:
		if record.CompletedAt == nil || validateUTCTimestamp(*record.CompletedAt) != nil || record.CompletedAt.Before(record.IssuedAt) ||
			record.MutationObservation != domain.MutationOccurred || record.Failure.String() != "" {
			return ErrInvalidWipeRecord
		}
	case DeletionFailed:
		if record.CompletedAt == nil || validateUTCTimestamp(*record.CompletedAt) != nil || record.CompletedAt.Before(record.IssuedAt) ||
			!record.MutationObservation.Valid() || record.Failure.String() == "" {
			return ErrInvalidWipeRecord
		}
	default:
		return ErrInvalidWipeRecord
	}
	return nil
}

// ParseDeletionRecordV1 accepts only strict canonical bytes with a valid
// integrity seal. Cross-record history validation is performed by the durable
// wipe store after every object under the typed prefix has been read.
func ParseDeletionRecordV1(input []byte) (DeletionRecordV1, error) {
	var record DeletionRecordV1
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return DeletionRecordV1{}, ErrInvalidWipeRecord
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return DeletionRecordV1{}, ErrInvalidWipeRecord
	}
	canonical, err := record.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, input) {
		return DeletionRecordV1{}, ErrInvalidWipeRecord
	}
	return record, nil
}

func validateWipeRecord(record WipeRecordV1) error {
	if record.MaxLifetimeSeconds < int64(MinWipeLifetime/time.Second) || record.MaxLifetimeSeconds > int64(MaxWipeLifetime/time.Second) {
		return ErrInvalidWipeRecord
	}
	if record.Mode != ModeTestWipe || !projectIDPattern.MatchString(record.ProjectID) || record.RunNumber == 0 ||
		!sha256Pattern.MatchString(record.HarnessIntegritySHA256) || !sha256Pattern.MatchString(record.InventoryRevision) ||
		validateUTCTimestamp(record.PlannedAt) != nil || validateUTCTimestamp(record.InventoryValidUntil) != nil ||
		!record.PlannedAt.Before(record.InventoryValidUntil) || record.InventoryValidUntil.Sub(record.PlannedAt) > MaxInventoryLifetime ||
		record.IgnoredForeign < 0 || record.Deletions == nil || record.Retained == nil || record.Deferred == nil || record.Protected == nil {
		return ErrInvalidWipeRecord
	}
	phase := isolation.BootstrapPhase(record.BootstrapPhase)
	usability := isolation.TestUsability(record.TestUsability)
	if (phase != isolation.BootstrapPhasePending && phase != isolation.BootstrapPhaseOpen) ||
		(usability != isolation.TestUsabilityUnusable && usability != isolation.TestUsabilityUsable) ||
		phase == isolation.BootstrapPhasePending && usability != isolation.TestUsabilityUnusable {
		return ErrInvalidWipeRecord
	}
	switch record.Disposition {
	case DispositionFirstRunObserveOnly:
		if record.RunNumber != 1 {
			return ErrInvalidWipeRecord
		}
	case DispositionHarnessNotUsable:
		if record.RunNumber == 1 || phase == isolation.BootstrapPhaseOpen && usability == isolation.TestUsabilityUsable {
			return ErrInvalidWipeRecord
		}
	case DispositionNothingExpired:
		if record.RunNumber == 1 || phase != isolation.BootstrapPhaseOpen || usability != isolation.TestUsabilityUsable || len(record.Deletions) != 0 {
			return ErrInvalidWipeRecord
		}
	case DispositionDelete:
		if record.RunNumber == 1 || phase != isolation.BootstrapPhaseOpen || usability != isolation.TestUsabilityUsable || len(record.Deletions) == 0 {
			return ErrInvalidWipeRecord
		}
	default:
		return ErrInvalidWipeRecord
	}
	seen := make(map[string]struct{}, len(record.Deletions)+len(record.Retained)+len(record.Deferred)+len(record.Protected))
	previousRank, previousKey := 0, ""
	for index, deletion := range record.Deletions {
		key, err := validatePlannedDeletion(record, deletion, index+1)
		rank := cleanupCapabilityRank(deletion.Capability)
		if err != nil || rank < previousRank || rank == previousRank && key <= previousKey || addRecordKey(seen, key) != nil {
			return ErrInvalidWipeRecord
		}
		previousRank, previousKey = rank, key
	}
	previousRank, previousKey = 0, ""
	for _, retained := range record.Retained {
		if retained.Reason != "not expired" || retained.ExpiresAt == nil || validateUTCTimestamp(*retained.ExpiresAt) != nil ||
			!retained.ExpiresAt.After(record.PlannedAt) || len(retained.BlockedBy) != 0 {
			return ErrInvalidWipeRecord
		}
		key, err := recordedResourceKey(record.ProjectID, retained.Capability, retained.Project, retained.Scope, retained.Location, retained.Name)
		rank := cleanupCapabilityRank(retained.Capability)
		if err != nil || rank < previousRank || rank == previousRank && key <= previousKey || addRecordKey(seen, key) != nil {
			return ErrInvalidWipeRecord
		}
		previousRank, previousKey = rank, key
	}
	previousKey = ""
	for _, deferred := range record.Deferred {
		if deferred.Capability != isolation.CleanupComputeDisks || deferred.Reason != "attached to an instance outside this selection" ||
			deferred.ExpiresAt != nil || len(deferred.BlockedBy) == 0 || !sort.StringsAreSorted(deferred.BlockedBy) || hasDuplicateStrings(deferred.BlockedBy) {
			return ErrInvalidWipeRecord
		}
		key, err := recordedResourceKey(record.ProjectID, deferred.Capability, deferred.Project, deferred.Scope, deferred.Location, deferred.Name)
		if err != nil || key <= previousKey || addRecordKey(seen, key) != nil {
			return ErrInvalidWipeRecord
		}
		previousKey = key
	}
	previousKey = ""
	for _, protected := range record.Protected {
		if protected.Capability != "" || protected.Reason != "permanent harness singleton" || protected.ExpiresAt != nil || len(protected.BlockedBy) != 0 ||
			protected.Project != record.ProjectID || protected.Location != "global" ||
			(protected.Name != isolation.TestIAPSSHFirewallName && protected.Name != isolation.TestInternalFirewallName) {
			return ErrInvalidWipeRecord
		}
		key, err := recordedResourceKey(record.ProjectID, isolation.CleanupComputeFirewalls, protected.Project, protected.Scope, protected.Location, protected.Name)
		if err != nil || key <= previousKey || addRecordKey(seen, key) != nil {
			return ErrInvalidWipeRecord
		}
		previousKey = key
	}
	return nil
}

func cleanupCapabilityRank(capability isolation.CleanupCapability) int {
	switch capability {
	case isolation.CleanupComputeInstances:
		return 1
	case isolation.CleanupComputeDisks:
		return 2
	case isolation.CleanupComputeFirewalls:
		return 3
	default:
		return 4
	}
}

func validatePlannedDeletion(record WipeRecordV1, deletion PlannedDeletionV1, sequence int) (string, error) {
	if deletion.Sequence != sequence || deletion.Attempt == 0 || validateUTCTimestamp(deletion.CreatedAt) != nil ||
		validateUTCTimestamp(deletion.ExpiredAt) != nil || !deletion.ExpiredAt.After(deletion.CreatedAt) ||
		deletion.ExpiredAt.After(record.PlannedAt) || deletion.ExpiredAt.Sub(deletion.CreatedAt) > time.Duration(record.MaxLifetimeSeconds)*time.Second {
		return "", ErrInvalidWipeRecord
	}
	prefix, err := isolation.RunResourcePrefix(deletion.RunID)
	if err != nil || !strings.HasPrefix(deletion.Name, prefix) || len(deletion.Name) == len(prefix) {
		return "", ErrInvalidWipeRecord
	}
	if deletion.KeepDisks != (deletion.Capability == isolation.CleanupComputeInstances) {
		return "", ErrInvalidWipeRecord
	}
	if !validProviderID(deletion.ProviderID) || !sha256Pattern.MatchString(deletion.ObservationRevision) {
		return "", ErrInvalidWipeRecord
	}
	return recordedResourceKey(record.ProjectID, deletion.Capability, deletion.Project, deletion.Scope, deletion.Location, deletion.Name)
}

func recordedResourceKey(wantProject string, capability isolation.CleanupCapability, project string, scope isolation.ResourceScope, location, name string) (string, error) {
	if project != wantProject || strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return "", ErrInvalidWipeRecord
	}
	identity := isolation.ResourceIdentity{Project: project, Service: isolation.ComputeServiceName, Location: location, Name: name}
	switch capability {
	case isolation.CleanupComputeInstances:
		identity.Kind, identity.Scope = isolation.ComputeInstanceKind, scope
		if scope != isolation.ResourceScopeZone {
			return "", ErrInvalidWipeRecord
		}
	case isolation.CleanupComputeDisks:
		identity.Kind, identity.Scope = isolation.ComputeDiskKind, scope
		if scope != isolation.ResourceScopeZone && scope != isolation.ResourceScopeRegion {
			return "", ErrInvalidWipeRecord
		}
	case isolation.CleanupComputeFirewalls:
		identity.Kind, identity.Scope = isolation.ComputeFirewallKind, scope
		if scope != isolation.ResourceScopeGlobal {
			return "", ErrInvalidWipeRecord
		}
	default:
		return "", ErrInvalidWipeRecord
	}
	key, err := isolation.CanonicalTargetKey(identity)
	if err != nil {
		return "", ErrInvalidWipeRecord
	}
	return key, nil
}

func addRecordKey(seen map[string]struct{}, key string) error {
	if _, duplicate := seen[key]; duplicate {
		return ErrInvalidWipeRecord
	}
	seen[key] = struct{}{}
	return nil
}

func hasDuplicateStrings(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index] == values[index-1] {
			return true
		}
	}
	return false
}

func planRecord(plan WipePlan) WipeRecordV1 {
	selection := plan.Selection
	record := WipeRecordV1{
		SchemaVersion: WipeRecordSchemaV1, Mode: plan.Mode, ProjectID: plan.ProjectID, RunNumber: plan.RunNumber,
		HarnessIntegritySHA256: plan.HarnessIntegritySHA256, BootstrapPhase: string(plan.BootstrapPhase),
		TestUsability: string(plan.TestUsability), Disposition: plan.Disposition,
		InventoryRevision: selection.InventoryRevision, InventoryValidUntil: selection.InventoryValidUntil, PlannedAt: selection.Now,
		MaxLifetimeSeconds: int64(selection.MaxLifetime / time.Second), IgnoredForeign: selection.Ignored,
		Deletions: make([]PlannedDeletionV1, 0, len(selection.Deletions)),
		Retained:  make([]RecordedResourceV1, 0, len(selection.Retained)),
		Deferred:  make([]RecordedResourceV1, 0, len(selection.Deferred)),
		Protected: make([]RecordedResourceV1, 0, len(selection.Protected)),
	}
	for _, deletion := range selection.Deletions {
		record.Deletions = append(record.Deletions, plannedDeletion(deletion))
	}
	for _, retained := range selection.Retained {
		expires := retained.ExpiresAt
		record.Retained = append(record.Retained, RecordedResourceV1{
			Capability: retained.Capability, Project: retained.Identity.Project, Scope: retained.Identity.Scope, Location: retained.Identity.Location,
			Name: retained.Identity.Name, Reason: "not expired", ExpiresAt: &expires,
		})
	}
	for _, deferred := range selection.Deferred {
		record.Deferred = append(record.Deferred, RecordedResourceV1{
			Capability: isolation.CleanupComputeDisks, Project: deferred.Identity.Project, Scope: deferred.Identity.Scope, Location: deferred.Identity.Location,
			Name: deferred.Identity.Name, Reason: deferred.Reason, BlockedBy: append([]string(nil), deferred.BlockedBy...),
		})
	}
	for _, protected := range selection.Protected {
		record.Protected = append(record.Protected, RecordedResourceV1{
			Project: protected.Identity.Project, Scope: protected.Identity.Scope, Location: protected.Identity.Location,
			Name: protected.Identity.Name, Reason: "permanent harness singleton",
		})
	}
	return record
}

func plannedDeletion(deletion Deletion) PlannedDeletionV1 {
	return PlannedDeletionV1{
		Sequence: deletion.Sequence, Capability: deletion.Capability, Project: deletion.Identity.Project,
		Scope: deletion.Identity.Scope, Location: deletion.Identity.Location, Name: deletion.Identity.Name,
		ProviderID: deletion.ProviderID, ObservationRevision: deletion.ObservationRevision, RunID: deletion.RunID,
		CreatedAt: deletion.CreatedAt, ExpiredAt: deletion.ExpiredAt, KeepDisks: deletion.KeepDisks, Attempt: deletion.Attempt,
	}
}

func sealDeletionRecord(record DeletionRecordV1) (DeletionRecordV1, error) {
	record.SchemaVersion = DeletionRecordSchemaV1
	record.IntegritySHA256 = ""
	fingerprint, err := canonicalFingerprint(record)
	if err != nil {
		return DeletionRecordV1{}, err
	}
	record.IntegritySHA256 = fingerprint
	return record, nil
}

func canonicalFingerprint(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", inputError("record", "could not be encoded canonically")
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
