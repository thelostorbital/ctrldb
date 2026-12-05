// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// RestoreReviewValidity bounds approval and execution of one restore
// rehearsal, including copy, target initialization, both restores and the
// evidence-based deletion of every temporary resource.
const RestoreReviewValidity = 2 * time.Hour

// RestoreSource identifies the completed deployment and the backup storage a
// rehearsal reads, from that deployment's own verified apply records.
type RestoreSource struct {
	Instance         string `json:"instance"`
	Member           string `json:"member"`
	Bucket           string `json:"bucket"`
	BucketGeneration string `json:"bucketGeneration"`
	Prefix           string `json:"prefix"`
}

// RestoreBackup is the CtrlDB-created base backup the rehearsal restores,
// chosen from its completed PBM metadata object at review time.
type RestoreBackup struct {
	Name               string    `json:"name"`
	MetadataObject     string    `json:"metadataObject"`
	MetadataGeneration string    `json:"metadataGeneration"`
	LastWriteSeconds   uint32    `json:"lastWriteSeconds"`
	MetadataCreated    time.Time `json:"metadataCreated"`
}

// RestoreReview is the hash-approved rehearsal of one completed deployment:
// what is read, what is copied, the isolated target that is created and the
// bounded cost. It authorizes nothing by itself.
type RestoreReview struct {
	Schema              string          `json:"schema"`
	Class               string          `json:"class"`
	Account             string          `json:"account"`
	Project             string          `json:"project"`
	ProjectNumber       string          `json:"projectNumber"`
	Environment         string          `json:"environment"`
	ApplyOperationID    string          `json:"applyOperationId"`
	OperationID         string          `json:"operationId"`
	ApplyApprovalSHA256 string          `json:"applyApprovalSha256"`
	ApplyApprovedAt     time.Time       `json:"applyApprovedAt"`
	ApplyPlan           json.RawMessage `json:"applyPlan"`
	Source              RestoreSource   `json:"source"`
	Backup              RestoreBackup   `json:"backup"`
	// CopyObjects and CopyBytes are the prefix observed at review; execution
	// copies a fresh listing that must contain the reviewed backup and stay
	// within MaxCopyBytes.
	CopyObjects  int64 `json:"copyObjects"`
	CopyBytes    int64 `json:"copyBytes"`
	MaxCopyBytes int64 `json:"maxCopyBytes"`
	// TargetPlan is the compiled plan of the derived isolated target; only its
	// RestoreTargetResources are created, then deleted.
	TargetPlan json.RawMessage `json:"targetPlan"`
	// Cleanup disables protection on the temporary VM before deleting it.
	DisableTargetDeletionProtection bool `json:"disableTargetDeletionProtection"`
	// Cost is the priced forecast of the target's compute and disks for the
	// whole review validity; SubtotalMicros is the approved ceiling.
	Cost           json.RawMessage `json:"cost"`
	SubtotalMicros int64           `json:"subtotalMicros"`
	CreatedAt      time.Time       `json:"createdAt"`
	ValidUntil     time.Time       `json:"validUntil"`
}

var (
	restoreMember      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?:27017$`)
	restoreBackupName  = regexp.MustCompile(`^ctrldb-[0-9a-f]{24}$`)
	restoreGeneration  = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	restorePrefixValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}$`)
)

// ParseRestoreReview accepts only canonical bytes of a complete review whose
// target is exactly the deterministic derivation of the source deployment.
func ParseRestoreReview(raw []byte) (RestoreReview, error) {
	var r RestoreReview
	if len(raw) == 0 || len(raw) > 3*MaxPlanBytes {
		return r, rejected("restore review missing or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.More() {
		return RestoreReview{}, rejected("restore review malformed")
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return RestoreReview{}, rejected("restore review not canonical")
	}
	if err := r.validate(); err != nil {
		return RestoreReview{}, err
	}
	return r, nil
}

func (r RestoreReview) validate() error {
	if !r.DisableTargetDeletionProtection {
		return rejected("restore review must explicitly include target protection cleanup")
	}
	if r.Schema != "RestoreReviewV1" || r.Account == "" || r.Project == "" || !teardownProjectNum.MatchString(r.ProjectNumber) || r.Environment == "" || (r.Class != "disposable" && r.Class != "staging" && r.Class != "production") {
		return rejected("restore review identity invalid")
	}
	if !teardownOperationID.MatchString(r.ApplyOperationID) || !teardownOperationID.MatchString(r.OperationID) || r.ApplyOperationID == r.OperationID {
		return rejected("restore review operation identities invalid")
	}
	if !teardownSHA256.MatchString(r.ApplyApprovalSHA256) || r.ApplyApprovedAt.IsZero() || r.ApplyApprovedAt.Location() != time.UTC || !r.ApplyApprovedAt.Before(r.CreatedAt) {
		return rejected("restore review apply binding invalid")
	}
	if r.CreatedAt.IsZero() || !r.ValidUntil.After(r.CreatedAt) || r.ValidUntil.Sub(r.CreatedAt) > RestoreReviewValidity || r.CreatedAt.Location() != time.UTC || r.ValidUntil.Location() != time.UTC {
		return rejected("restore review validity invalid")
	}
	source, err := Parse(r.ApplyPlan)
	if err != nil {
		return rejected("restore review apply plan invalid")
	}
	review, err := source.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return rejected("restore review apply plan does not match the deployment")
	}
	configuration, err := sourceConfiguration(source)
	if err != nil {
		return err
	}
	target, err := DeriveRestoreTarget(configuration, r.OperationID)
	if err != nil {
		return rejected("restore review target derivation")
	}
	plan, err := Parse(r.TargetPlan)
	if err != nil {
		return rejected("restore review target plan invalid")
	}
	targetReview, err := plan.Review(r.CreatedAt)
	planned, configErr := sourceConfiguration(plan)
	if err != nil || configErr != nil || targetReview.Validity != "current" || planned.Revision() != target.Configuration.Revision() || targetReview.Account != r.Account || targetReview.ExpiresAt.Before(r.ValidUntil) {
		return rejected("restore review target plan does not match the derived target")
	}
	s, b := r.Source, r.Backup
	if s.Instance != configuration.Instance() || !restoreMember.MatchString(s.Member) || !strings.HasPrefix(s.Member, s.Instance+".") || s.Bucket == "" || !restoreGeneration.MatchString(s.BucketGeneration) || s.Prefix != target.Prefix || !restorePrefixValue.MatchString(s.Prefix) {
		return rejected("restore review source invalid")
	}
	if !restoreBackupName.MatchString(b.Name) || b.MetadataObject != s.Prefix+"/"+b.Name+".pbm.json" || !restoreGeneration.MatchString(b.MetadataGeneration) || b.LastWriteSeconds == 0 || b.MetadataCreated.IsZero() || b.MetadataCreated.After(r.CreatedAt) {
		return rejected("restore review backup invalid")
	}
	if r.CopyObjects < 2 || r.CopyBytes <= 0 || r.MaxCopyBytes < r.CopyBytes || r.MaxCopyBytes > 2*r.CopyBytes+(1<<30) {
		return rejected("restore review copy bounds invalid")
	}
	if len(r.Cost) == 0 || !json.Valid(r.Cost) || r.SubtotalMicros <= 0 {
		return rejected("restore review cost invalid")
	}
	return nil
}

func sourceConfiguration(p Plan) (config.ProvisioningConfiguration, error) {
	var wire struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(p.JSON(), &wire) != nil {
		return config.ProvisioningConfiguration{}, rejected("restore review source manifest")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return config.ProvisioningConfiguration{}, rejected("restore review source manifest")
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return config.ProvisioningConfiguration{}, rejected("restore review source manifest")
	}
	return c, nil
}

// ValidAt reports whether the review may still be approved or executed.
func (r RestoreReview) ValidAt(at time.Time) bool {
	return !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}

// SHA256 is the hex digest of the canonical review bytes the operator types.
func (r RestoreReview) SHA256() (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Target returns the derived isolated target and its compiled plan.
func (r RestoreReview) Target() (RestoreTarget, Plan, error) {
	source, err := Parse(r.ApplyPlan)
	if err != nil {
		return RestoreTarget{}, Plan{}, rejected("restore review apply plan invalid")
	}
	configuration, err := sourceConfiguration(source)
	if err != nil {
		return RestoreTarget{}, Plan{}, err
	}
	target, err := DeriveRestoreTarget(configuration, r.OperationID)
	if err != nil {
		return RestoreTarget{}, Plan{}, rejected("restore review target derivation")
	}
	plan, err := Parse(r.TargetPlan)
	if err != nil {
		return RestoreTarget{}, Plan{}, rejected("restore review target plan invalid")
	}
	return target, plan, nil
}
