// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// MaxDeploymentCostReviewBytes limits the private, unredacted forecast attachment.
const MaxDeploymentCostReviewBytes = 2 << 20

// Only the attachment's review bindings are imported. Receipts remain opaque
// proposal material; execution must obtain fresh original provider observations
// and compare their assumptions with this approved attachment. Neither a hash
// nor this parser proves the truth of a quoted price or permits a mutation.
func validateDeploymentCostConsent(raw []byte, approvedHash string, review provision.Review, at time.Time) error {
	fail := func() error { return invalidBootstrapRecord("deployment cost review binding") }
	if len(raw) == 0 || len(raw) > MaxDeploymentCostReviewBytes || !sha256Pattern.MatchString(approvedHash) {
		return fail()
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != approvedHash || rejectDuplicateKeys(raw) != nil {
		return fail()
	}
	type component struct {
		Name       string
		Micros     int64
		ValidUntil time.Time
		Receipt    json.RawMessage
	}
	var wire struct {
		Schema, PlanSHA256, ProjectNumber, Currency string
		Seconds, SubtotalMicros                     int64
		CompleteDeploymentEstimate                  bool
		ObservedAt, ValidUntil                      time.Time
		Components                                  []component
	}
	if decodeStrictSeed(raw, &wire) != nil {
		return fail()
	}
	canonical, err := json.Marshal(wire)
	number, numberErr := strconv.ParseUint(wire.ProjectNumber, 10, 64)
	if err != nil || !bytes.Equal(canonical, raw) || numberErr != nil || number == 0 || strconv.FormatUint(number, 10) != wire.ProjectNumber || wire.Schema != "DeploymentCostEvidenceV1" || wire.PlanSHA256 != review.DocumentSHA256 || wire.Currency != "USD" || wire.CompleteDeploymentEstimate || wire.SubtotalMicros < 0 || !validUTC(wire.ObservedAt) || !validUTC(wire.ValidUntil) || at.Before(wire.ObservedAt) || !at.Before(wire.ValidUntil) || wire.ValidUntil.After(review.ExpiresAt) {
		return fail()
	}
	// Monthly ceilings are compared only with a full calendar-month duration.
	// The CLI requires its exact named UTC month when producing this attachment.
	if wire.Seconds < 28*86400 || wire.Seconds > 31*86400 || wire.Seconds%86400 != 0 || (review.EnforceCostCeiling && wire.SubtotalMicros > review.MonthlyCostCeilingMicros) {
		return fail()
	}
	names := []string{"computeAndDisks", "storage", "backupCopy", "premiumInternet", "restoreCapacity", "protectionServices", "monitoring", "auditArchive", "networkLogs", "computeTransfer", "publicNAT"}
	if len(wire.Components) != len(names) {
		return fail()
	}
	var total int64
	for i, row := range wire.Components {
		if row.Name != names[i] || row.Micros < 0 || total > math.MaxInt64-row.Micros || !validUTC(row.ValidUntil) || row.ValidUntil.Before(wire.ValidUntil) || len(row.Receipt) == 0 {
			return fail()
		}
		// Receipt contents are reviewed bytes, not reconstructed live authority.
		// Reject foreign plan references even within those opaque attachments.
		var header struct {
			PlanSHA256 string `json:"planSha256"`
		}
		if json.Unmarshal(row.Receipt, &header) != nil || header.PlanSHA256 != wire.PlanSHA256 {
			return fail()
		}
		total += row.Micros
	}
	if total != wire.SubtotalMicros {
		return fail()
	}
	return nil
}

// ReviewedCostCurrentAt checks the saved proposal's original review window.
// It never refreshes prices or proves current provider/execution readiness.
func (a DeploymentApproval) ReviewedCostCurrentAt(at time.Time) bool {
	if !a.ValidAt(at) || len(a.record.CostReview) == 0 {
		return false
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		return false
	}
	review, err := plan.Review(at)
	return err == nil && validateDeploymentCostConsent(a.record.CostReview, a.record.CostReviewSHA256, review, at) == nil
}

// ReviewedProjectNumber returns the project number from the sealed historical
// cost attachment. Its shape is DeploymentCostEvidenceV1, not the fresh
// execution wrapper with a nested forecast. This identifies the reviewed
// project only; callers must still check current provider identity.
func (a DeploymentApproval) ReviewedProjectNumber() (string, error) {
	if a.record.WorkflowID != domain.ProvisioningWorkflowID || !a.ValidAt(a.record.ApprovedAt) || len(a.record.CostReview) == 0 {
		return "", invalidBootstrapRecord("reviewed project number unavailable")
	}
	var cost struct{ Schema, ProjectNumber string }
	if json.Unmarshal(a.record.CostReview, &cost) != nil || cost.Schema != "DeploymentCostEvidenceV1" {
		return "", invalidBootstrapRecord("reviewed project number unavailable")
	}
	number, err := strconv.ParseUint(cost.ProjectNumber, 10, 64)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != cost.ProjectNumber {
		return "", invalidBootstrapRecord("reviewed project number unavailable")
	}
	return cost.ProjectNumber, nil
}
