// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const MaxPlanBytes = 8 << 20

var reviewHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse validates a saved review artifact, not the truth or current freshness of
// its referenced provider inventory. An unkeyed hash is not operator approval.
// Reconstructing all derived fields also rejects rehashed edits to resource
// identities, step ordering, software configuration and execution blockers.
func Parse(encoded []byte) (Plan, error) {
	if len(encoded) == 0 || len(encoded) > MaxPlanBytes {
		return Plan{}, rejected("review size")
	}
	var wire planWire
	if json.Unmarshal(encoded, &wire) != nil || !reviewHash.MatchString(wire.InventoryRevision) || !reviewHash.MatchString(wire.DocumentSHA256) || !validReviewAccount(wire.Account) || wire.CreatedAt.IsZero() || wire.CreatedAt.Location() != time.UTC || wire.ExpiresAt.Location() != time.UTC || !wire.ExpiresAt.After(wire.CreatedAt) {
		return Plan{}, rejected("review identity or validity window")
	}
	evidenceUntil := wire.ExpiresAt
	legacy := wire.Schema == "ProvisioningPlanV1"
	if legacy {
		if wire.EvidenceExpiresAt != nil {
			return Plan{}, rejected("legacy evidence window")
		}
	} else {
		if wire.Schema != "ProvisioningPlanV2" || wire.EvidenceExpiresAt == nil {
			return Plan{}, rejected("review schema or evidence window")
		}
		evidenceUntil = *wire.EvidenceExpiresAt
	}
	if evidenceUntil.Location() != time.UTC || !evidenceUntil.After(wire.CreatedAt) || evidenceUntil.Sub(wire.CreatedAt) > observation.MaxEvidenceLifetime {
		return Plan{}, rejected("review evidence validity")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return Plan{}, rejected("review manifest")
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return Plan{}, rejected("review provisioning inputs")
	}
	resources, err := desiredResources(c)
	if err != nil {
		return Plan{}, err
	}
	seen := make(map[string]bool)
	for _, resource := range resources {
		location := resource.Location
		if resource.Kind == observation.ResourceBucket {
			location = "global"
		}
		key := string(resource.Kind) + "/" + location + "/" + resource.Name
		if seen[key] {
			return Plan{}, rejected("review resource identities collide")
		}
		seen[key] = true
	}
	if len(wire.BootImage) > 0 {
		request, err := BootImageRequest(c, wire.Account)
		if err != nil {
			return Plan{}, err
		}
		until, err := bootreview.InspectImage(wire.BootImage, request, wire.CreatedAt)
		if err != nil || evidenceUntil.After(until) {
			return Plan{}, rejected("boot image review validity")
		}
	}
	if len(wire.PublicBootSource) > 0 {
		request, err := BootImageRequest(c, wire.Account)
		if err != nil {
			return Plan{}, err
		}
		until, err := bootreview.InspectPublicSource(wire.PublicBootSource, request, wire.BootImage, wire.CreatedAt)
		if err != nil || evidenceUntil.After(until) {
			return Plan{}, rejected("public boot source review validity")
		}
	}
	if len(wire.BootMetadata) > 0 {
		until, err := bootreview.InspectMetadata(wire.BootMetadata, wire.Account, c.Project(), c.Zone(), wire.CreatedAt)
		if err != nil || evidenceUntil.After(until) {
			return Plan{}, rejected("boot metadata review validity")
		}
	}
	expected, err := encodeReview(c, resources, wire.Account, wire.InventoryRevision, wire.CreatedAt, evidenceUntil, wire.BootImage, wire.BootMetadata, wire.PublicBootSource, legacy, wire.NetworkRequests != nil, wire.ApplicationFirewall != nil, wire.StorageProfiles != nil, wire.NetworkOwnership != "", reviewIncludesSubnetOwnership(wire.NetworkRequests), wire.ControlBucketRequest != nil, wire.AuditBucketRequest != nil, reviewIncludesNATTier(wire.NetworkRequests), reviewIncludesRouterOwnership(wire.NetworkRequests), reviewIncludesAddressOwnership(wire.NetworkRequests), wire.IdentityRequests != nil, reviewIncludesFirewallOwnership(wire.NetworkRequests), wire.HostAccessRequests != nil, wire.PricingShape, wire.HostExecutor, wire.RecoverySource)
	if err != nil || !bytes.Equal(encoded, expected.encoded) {
		return Plan{}, rejected("review is noncanonical, corrupt or differs from supported workflow")
	}
	return expected, nil
}

func validReviewAccount(value string) bool {
	parts := strings.Split(value, "@")
	return len(value) <= 254 && len(parts) == 2 && parts[0] != "" && parts[1] != "" && strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// Review is a detached inspection view. Validity describes only the saved
// time window; it does not refresh provider evidence or authorize execution.
type BootImageReview struct {
	ImageProject string `json:"imageProject"`
	Image        struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"image"`
}

type Review struct {
	HostResourceReads        HostResourceReadRequirements   `json:"hostResourceReads"`
	PolicySHA256             string                         `json:"policySha256"`
	NetworkPermissions       []NetworkPermissionRequirement `json:"networkCreationPermissions,omitempty"`
	MonthlyCostCeilingMicros int64                          `json:"monthlyCostCeilingMicros"`
	EnforceCostCeiling       bool                           `json:"enforceCostCeiling"`
	CreatedAt                time.Time                      `json:"createdAt"`
	EvidenceExpiresAt        time.Time                      `json:"evidenceExpiresAt"`
	EvidenceValidity         string                         `json:"evidenceValidity"`
	BootImage                *BootImageReview               `json:"bootImage,omitempty"`
	Schema                   string                         `json:"schema"`
	InspectedAt              time.Time                      `json:"inspectedAt"`
	Validity                 string                         `json:"validity"`
	ApprovalReady            bool                           `json:"approvalReady"`
	DocumentSHA256           string                         `json:"documentSha256"`
	Plan                     json.RawMessage                `json:"plan"`
	Account                  string                         `json:"account"`
	Project                  string                         `json:"project"`
	Environment              string                         `json:"environment"`
	ExpiresAt                time.Time                      `json:"expiresAt"`
	Resources                []Resource                     `json:"resources"`
	Steps                    []Step                         `json:"steps"`
	Blockers                 []string                       `json:"blockers"`
}

// planReviewMetadata contains only deterministic projections of the validated
// manifest and canonical plan. View stores no inspection time or provider freshness.
// Parse still reconstructs and compares the entire saved document before a
// Plan escapes. Each Review verifies this in-process binding and independently
// evaluates both time windows; no credential or provider observation is cached.
type planReviewMetadata struct {
	View                     Review
	HostResourceReads        HostResourceReadRequirements
	PolicySHA256             string
	NetworkPermissions       []NetworkPermissionRequirement
	MonthlyCostCeilingMicros int64
	EnforceCostCeiling       bool
}

func makePlanReviewMetadata(c config.ProvisioningConfiguration, wire planWire) ([]byte, error) {
	policy, err := config.BuildPolicySnapshot(c.Manifest())
	if err != nil {
		return nil, rejected("review approval policy")
	}
	permissions, err := networkPermissionRequirements(c, wire.NetworkRequests, wire.ApplicationFirewall)
	if err != nil {
		return nil, err
	}
	evidenceUntil := wire.ExpiresAt
	if wire.EvidenceExpiresAt != nil {
		evidenceUntil = *wire.EvidenceExpiresAt
	}
	var image *BootImageReview
	if len(wire.BootImage) > 0 {
		image = &BootImageReview{}
		if json.Unmarshal(wire.BootImage, image) != nil {
			return nil, rejected("image review")
		}
	}
	view := Review{CreatedAt: wire.CreatedAt, EvidenceExpiresAt: evidenceUntil, BootImage: image, Schema: "ProvisioningReviewV1", DocumentSHA256: wire.DocumentSHA256, Account: wire.Account, Project: wire.Project, Environment: wire.Environment, ExpiresAt: wire.ExpiresAt, Resources: wire.Resources, Steps: wire.Steps, Blockers: wire.Blockers}
	return json.Marshal(planReviewMetadata{view, hostResourceReads(c), policy.SHA256(), permissions, c.MonthlyCostCeilingMicros(), c.EnforceCostCeiling()})
}

func sealPlanReview(encoded, metadata []byte) [sha256.Size]byte {
	// Fixed-width digests make the binding independent of concatenation boundaries.
	documentHash, metadataHash := sha256.Sum256(encoded), sha256.Sum256(metadata)
	var pair [2 * sha256.Size]byte
	copy(pair[:sha256.Size], documentHash[:])
	copy(pair[sha256.Size:], metadataHash[:])
	return sha256.Sum256(pair[:])
}

func (p Plan) Review(now time.Time) (Review, error) {
	if now.IsZero() || len(p.encoded) == 0 || len(p.encoded) > MaxPlanBytes || len(p.reviewMetadata) == 0 || p.reviewSeal == ([sha256.Size]byte{}) || p.reviewSeal != sealPlanReview(p.encoded, p.reviewMetadata) {
		return Review{}, rejected("inspection clock or validated plan unavailable")
	}
	var metadata planReviewMetadata
	if json.Unmarshal(p.reviewMetadata, &metadata) != nil {
		return Review{}, rejected("inspection document")
	}
	view := metadata.View
	view.HostResourceReads, view.PolicySHA256, view.NetworkPermissions = metadata.HostResourceReads, metadata.PolicySHA256, metadata.NetworkPermissions
	view.MonthlyCostCeilingMicros, view.EnforceCostCeiling = metadata.MonthlyCostCeilingMicros, metadata.EnforceCostCeiling
	view.InspectedAt, view.Plan = now.UTC(), p.JSON()
	view.Validity, view.EvidenceValidity = "current", "current"
	if now.Before(view.CreatedAt) {
		view.Validity, view.EvidenceValidity = "not-yet-valid", "not-yet-valid"
	} else {
		if !now.Before(view.ExpiresAt) {
			view.Validity = "expired"
		}
		if !now.Before(view.EvidenceExpiresAt) {
			view.EvidenceValidity = "expired"
		}
	}
	return view, nil
}

// PublicSourceInputs exposes detached review inputs only while the original
// plan is current. It does not refresh evidence or authorize a mutation.
func (p Plan) PublicSourceInputs(at time.Time) (bootreview.ImageRequest, []byte, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return bootreview.ImageRequest{}, nil, rejected("public source plan expired or unavailable")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.PublicBootSource) == 0 {
		return bootreview.ImageRequest{}, nil, rejected("public source review missing")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return bootreview.ImageRequest{}, nil, err
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return bootreview.ImageRequest{}, nil, err
	}
	request, err := BootImageRequest(c, wire.Account)
	return request, bytes.Clone(wire.PublicBootSource), err
}

// BootMetadataInputs returns the exact reviewed inheritance scope and digest
// while the plan is current. The receipt is review data, not provider evidence.
func (p Plan) BootMetadataInputs(at time.Time) (bootreview.MetadataDocument, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return bootreview.MetadataDocument{}, rejected("metadata plan expired or unavailable")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.BootMetadata) == 0 {
		return bootreview.MetadataDocument{}, rejected("metadata review missing")
	}
	var metadata bootreview.MetadataDocument
	if json.Unmarshal(wire.BootMetadata, &metadata) != nil {
		return bootreview.MetadataDocument{}, rejected("metadata review invalid")
	}
	return metadata, nil
}
