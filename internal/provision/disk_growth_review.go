// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// DiskGrowthReviewValidity bounds consent, not the recurring storage charge.
const DiskGrowthReviewValidity = 30 * time.Minute

// DiskGrowthIdentity must be established from original creation/adoption
// evidence and freshly re-read. Parsing an identity is not custody proof.
type DiskGrowthIdentity = vmmaintenance.Identity

// DiskGrowthCost is reviewed proposal data. Execution must independently
// reprice the whole deployment and the increment and enforce its cost policy.
// Receipt hashes bind the exact private forecasts; they do not prove prices.
type DiskGrowthCost struct {
	Currency                string    `json:"currency"`
	Month                   time.Time `json:"month"`
	Seconds                 int64     `json:"seconds"`
	CurrentMonthlyMicros    int64     `json:"currentMonthlyMicros"`
	IncrementMonthlyMicros  int64     `json:"incrementMonthlyMicros"`
	TotalMonthlyMicros      int64     `json:"totalMonthlyMicros"`
	CurrentForecastSHA256   string    `json:"currentForecastSha256"`
	IncrementForecastSHA256 string    `json:"incrementForecastSha256"`
	ObservedAt              time.Time `json:"observedAt"`
	ValidUntil              time.Time `json:"validUntil"`
}

// DiskGrowthReview binds consent to a larger data disk and its existing XFS
// volume. It never permits shrinking, formatting, replacing a disk or changing
// the boot disk. An interrupted provider resize is a partial outcome, not a
// successful filesystem expansion or permission to repeat the provider write.
// All record hashes are proposals until an execution gate reads and validates
// their original records; none of them grants mutation authority by import.
type DiskGrowthReview struct {
	Schema               string             `json:"schema"`
	Account              string             `json:"account"`
	Project              string             `json:"project"`
	ProjectNumber        string             `json:"projectNumber"`
	Environment          string             `json:"environment"`
	ApplyOperationID     string             `json:"applyOperationId"`
	OperationID          string             `json:"operationId"`
	ApplyApprovalSHA256  string             `json:"applyApprovalSha256"`
	ApplyApprovedAt      time.Time          `json:"applyApprovedAt"`
	ApplyPlan            json.RawMessage    `json:"applyPlan"`
	Zone                 string             `json:"zone"`
	Instance             DiskGrowthIdentity `json:"instance"`
	BootDisk             DiskGrowthIdentity `json:"bootDisk"`
	DataDisk             DiskGrowthIdentity `json:"dataDisk"`
	BootSizeGiB          int64              `json:"bootSizeGiB"`
	BootType             string             `json:"bootType"`
	DataType             string             `json:"dataType"`
	OldSizeGiB           int64              `json:"oldSizeGiB"`
	NewSizeGiB           int64              `json:"newSizeGiB"`
	DeviceName           string             `json:"deviceName"`
	Stack                string             `json:"stack"`
	MountPoint           string             `json:"mountPoint"`
	FilesystemUUID       string             `json:"filesystemUUID"`
	OriginalVolumeSHA256 string             `json:"originalVolumeSha256"`
	// A preceding successful growth is required when OldSizeGiB exceeds the
	// original manifest. The executor must validate the complete custody chain.
	PreviousGrowthOperationID string         `json:"previousGrowthOperationId,omitempty"`
	PreviousGrowthSHA256      string         `json:"previousGrowthSha256,omitempty"`
	RecoveryOperationID       string         `json:"recoveryOperationId"`
	RecoverySHA256            string         `json:"recoverySha256"`
	Cost                      DiskGrowthCost `json:"cost"`
	// Explicit consequences are part of the typed digest the operator approves.
	Irreversible    bool      `json:"irreversible"`
	RecurringCharge bool      `json:"recurringCharge"`
	CreatedAt       time.Time `json:"createdAt"`
	ValidUntil      time.Time `json:"validUntil"`
}

// ParseDiskGrowthReview accepts only canonical, closed-schema review bytes.
func ParseDiskGrowthReview(raw []byte) (DiskGrowthReview, error) {
	var r DiskGrowthReview
	if len(raw) == 0 || len(raw) > MaxPlanBytes+(64<<10) {
		return r, rejected("disk growth review missing or oversized")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return DiskGrowthReview{}, rejected("disk growth review malformed")
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return DiskGrowthReview{}, rejected("disk growth review not canonical")
	}
	if err := r.validate(); err != nil {
		return DiskGrowthReview{}, err
	}
	return r, nil
}

func (r DiskGrowthReview) validate() error {
	fail := func() error { return rejected("disk growth review binding invalid") }
	if r.Schema != "DiskGrowthReviewV1" || !teardownProjectNum.MatchString(r.ProjectNumber) || !r.Irreversible || !r.RecurringCharge {
		return fail()
	}
	if !teardownOperationID.MatchString(r.ApplyOperationID) || !teardownOperationID.MatchString(r.OperationID) || r.ApplyOperationID == r.OperationID || !teardownSHA256.MatchString(r.ApplyApprovalSHA256) {
		return fail()
	}
	if !growthUTC(r.ApplyApprovedAt) || !growthUTC(r.CreatedAt) || !growthUTC(r.ValidUntil) || !r.ApplyApprovedAt.Before(r.CreatedAt) || !r.CreatedAt.Before(r.ValidUntil) || r.ValidUntil.Sub(r.CreatedAt) > DiskGrowthReviewValidity {
		return fail()
	}
	plan, err := Parse(r.ApplyPlan)
	if err != nil {
		return fail()
	}
	review, err := plan.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return fail()
	}
	c, err := sourceConfiguration(plan)
	if err != nil || r.Zone != c.Zone() || r.Instance.Name != c.Instance() || r.BootDisk.Name != c.Instance()+"-boot" || r.DataDisk.Name != c.DataDisk() {
		return fail()
	}
	for _, identity := range []DiskGrowthIdentity{r.Instance, r.BootDisk, r.DataDisk} {
		n, err := strconv.ParseUint(identity.ID, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != identity.ID || !growthUTC(identity.CreatedAt) || identity.CreatedAt.Before(r.ApplyApprovedAt) || identity.CreatedAt.After(r.CreatedAt) {
			return fail()
		}
	}
	if r.BootDisk.ID == r.DataDisk.ID || r.BootDisk.Name == r.DataDisk.Name {
		return fail()
	}
	var manifest struct {
		Spec struct {
			Host struct {
				Stack string `json:"stackDir"`
				Boot  struct {
					Size int64  `json:"sizeGiB"`
					Type string `json:"type"`
				} `json:"bootDisk"`
				Data struct {
					Type   string `json:"type"`
					Device string `json:"deviceName"`
					Mount  string `json:"mount"`
				} `json:"dataDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return fail()
	}
	h := manifest.Spec.Host
	if r.BootSizeGiB != h.Boot.Size || r.BootType != h.Boot.Type || r.DataType != h.Data.Type || r.DeviceName != h.Data.Device || r.Stack != h.Stack || r.MountPoint != h.Data.Mount || !hostvolume.ValidUUID(r.FilesystemUUID) || !teardownSHA256.MatchString(r.OriginalVolumeSHA256) {
		return fail()
	}
	if r.OldSizeGiB < c.DataDiskGiB() || r.NewSizeGiB <= r.OldSizeGiB || r.NewSizeGiB > 65536 {
		return fail()
	}
	if r.OldSizeGiB == c.DataDiskGiB() {
		if r.PreviousGrowthOperationID != "" || r.PreviousGrowthSHA256 != "" {
			return fail()
		}
	} else if !teardownOperationID.MatchString(r.PreviousGrowthOperationID) || r.PreviousGrowthOperationID == r.OperationID || r.PreviousGrowthOperationID == r.ApplyOperationID || !teardownSHA256.MatchString(r.PreviousGrowthSHA256) {
		return fail()
	}
	if !teardownOperationID.MatchString(r.RecoveryOperationID) || r.RecoveryOperationID == r.OperationID || r.RecoveryOperationID == r.ApplyOperationID || r.RecoveryOperationID == r.PreviousGrowthOperationID || !teardownSHA256.MatchString(r.RecoverySHA256) {
		return fail()
	}
	if !r.Cost.valid(r.CreatedAt, r.ValidUntil) || (review.EnforceCostCeiling && r.Cost.TotalMonthlyMicros > review.MonthlyCostCeilingMicros) {
		return fail()
	}
	return nil
}

func growthUTC(at time.Time) bool { return !at.IsZero() && at.Location() == time.UTC }

func (c DiskGrowthCost) valid(created, until time.Time) bool {
	if c.Currency != "USD" || !growthUTC(c.Month) || c.Month.Day() != 1 || c.Month.Hour() != 0 || c.Month.Minute() != 0 || c.Month.Second() != 0 || c.Month.Nanosecond() != 0 {
		return false
	}
	end := c.Month.AddDate(0, 1, 0)
	if created.Before(c.Month) || !created.Before(end) || until.After(end) || c.Seconds != int64(end.Sub(c.Month)/time.Second) {
		return false
	}
	return c.CurrentMonthlyMicros >= 0 && c.IncrementMonthlyMicros > 0 && c.CurrentMonthlyMicros <= math.MaxInt64-c.IncrementMonthlyMicros && c.TotalMonthlyMicros == c.CurrentMonthlyMicros+c.IncrementMonthlyMicros &&
		teardownSHA256.MatchString(c.CurrentForecastSHA256) && teardownSHA256.MatchString(c.IncrementForecastSHA256) && growthUTC(c.ObservedAt) && growthUTC(c.ValidUntil) && !created.Before(c.ObservedAt) && created.Sub(c.ObservedAt) <= observation.MaxEvidenceLifetime && created.Before(c.ValidUntil) && c.ValidUntil.Sub(c.ObservedAt) <= DiskGrowthReviewValidity
}

// ValidAt checks validated content as well as the fixed review lifetime.
func (r DiskGrowthReview) ValidAt(at time.Time) bool {
	return r.validate() == nil && growthUTC(at) && !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}

// SHA256 returns a digest only for a structurally valid proposal.
func (r DiskGrowthReview) SHA256() (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
