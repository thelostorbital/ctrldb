// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package observation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

const ProvisioningInventorySchema = "ProvisioningInventoryV1"

var provisioningSchemas = []string{
	"gcloud-560/apis-enabled-v1", "gcloud-560/auth-list-v1",
	"gcloud-560/compute-addresses-v1", "gcloud-560/compute-disks-v1",
	"gcloud-560/compute-firewalls-v1", "gcloud-560/compute-instances-v1",
	"gcloud-560/compute-machine-types-v1", "gcloud-560/compute-networks-v1",
	"gcloud-560/compute-regions-v1", "gcloud-560/compute-routers-v1",
	"gcloud-560/compute-subnetworks-v1", "gcloud-560/compute-zones-v1",
	"gcloud-560/config-list-v1", "gcloud-560/iam-roles-v1", "gcloud-560/iam-service-accounts-v1",
	"gcloud-560/project-describe-v1", "gcloud-560/secrets-v1",
	"gcloud-560/storage-buckets-v2", "gcloud-560/version-v1",
}

var provisioningAPIs = []string{"compute.googleapis.com", "iam.googleapis.com", "secretmanager.googleapis.com", "storage.googleapis.com"}

func ProvisioningInventoryAPIs() []string { return append([]string(nil), provisioningAPIs...) }

var provisioningKinds = []ResourceKind{
	ResourceNetwork, ResourceSubnetwork, ResourceRouter, ResourceNAT,
	ResourceFirewall, ResourceInstance, ResourceDisk, ResourceAddress,
	ResourceServiceAccount, ResourceCustomRole, ResourceBucket, ResourceSecret,
}

// ProvisioningInventory is complete only for its closed resource-kind scope.
// It cannot be converted to HarnessPreflight and contains no deletion custody,
// permission grant, database health, or global bucket-name availability proof.
type ProvisioningInventory struct {
	payload        preflightPayload
	manifestSHA256 string
	revision       string
}

func ProvisioningSchemas() []string { return append([]string(nil), provisioningSchemas...) }
func ProvisioningResourceKinds() []ResourceKind {
	return append([]ResourceKind(nil), provisioningKinds...)
}

func NewProvisioningInventory(seed Seed, manifestSHA256 string) (ProvisioningInventory, error) {
	digest, err := hex.DecodeString(manifestSHA256)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != manifestSHA256 {
		return ProvisioningInventory{}, observationError("manifest", "requires canonical SHA-256")
	}
	payload := preflightPayload{
		Account: seed.Account, Project: seed.Project, Region: seed.Region, Zone: seed.Zone,
		GcloudVersion: seed.GcloudVersion, CompletenessPolicy: seed.CompletenessPolicy,
		ObservedAt: seed.ObservedAt, ValidUntil: seed.ValidUntil, Exhaustive: seed.Exhaustive,
		Schemas: append([]string(nil), seed.Schemas...), Regions: append([]Region(nil), seed.Regions...),
		Zones: append([]Zone(nil), seed.Zones...), MachineTypes: append([]MachineType(nil), seed.MachineTypes...),
		SubnetRanges: append([]SubnetRange(nil), seed.SubnetRanges...), Resources: append([]Resource(nil), seed.Resources...),
		APIs: append([]APIService(nil), seed.APIs...), Firewalls: cloneFirewalls(seed.Firewalls),
	}
	canonicalize(&payload)
	if err := validatePayloadSchemas(payload, provisioningSchemas); err != nil {
		return ProvisioningInventory{}, err
	}
	if len(payload.APIs) != len(provisioningAPIs) {
		return ProvisioningInventory{}, observationError("apis", "must cover every inventory service")
	}
	for _, service := range payload.APIs {
		if !slices.Contains(provisioningAPIs, service.Name) {
			return ProvisioningInventory{}, observationError("apis", "contains a foreign inventory service")
		}
	}
	for _, resource := range payload.Resources {
		if !slices.Contains(provisioningKinds, resource.Kind) {
			return ProvisioningInventory{}, observationError("scope", "contains an unobserved resource kind")
		}
	}
	content := payload
	content.ObservedAt, content.ValidUntil = time.Time{}, time.Time{}
	encoded, err := json.Marshal(struct {
		Schema         string           `json:"schema"`
		ManifestSHA256 string           `json:"manifestSha256"`
		Scope          []ResourceKind   `json:"scope"`
		Inventory      preflightPayload `json:"inventory"`
	}{ProvisioningInventorySchema, manifestSHA256, ProvisioningResourceKinds(), content})
	if err != nil {
		return ProvisioningInventory{}, observationError("inventory", "canonical encoding failed")
	}
	hash := sha256.Sum256(encoded)
	return ProvisioningInventory{payload: payload, manifestSHA256: manifestSHA256, revision: hex.EncodeToString(hash[:])}, nil
}

func (v ProvisioningInventory) Account() string        { return v.payload.Account }
func (v ProvisioningInventory) Project() string        { return v.payload.Project }
func (v ProvisioningInventory) Region() string         { return v.payload.Region }
func (v ProvisioningInventory) Zone() string           { return v.payload.Zone }
func (v ProvisioningInventory) GcloudVersion() string  { return v.payload.GcloudVersion }
func (v ProvisioningInventory) ManifestSHA256() string { return v.manifestSHA256 }
func (v ProvisioningInventory) Revision() string       { return v.revision }
func (v ProvisioningInventory) ObservedAt() time.Time  { return v.payload.ObservedAt }
func (v ProvisioningInventory) ValidUntil() time.Time  { return v.payload.ValidUntil }
func (v ProvisioningInventory) Resources() []Resource {
	return append([]Resource(nil), v.payload.Resources...)
}
func (v ProvisioningInventory) APIs() []APIService {
	return append([]APIService(nil), v.payload.APIs...)
}
func (v ProvisioningInventory) MachineTypes() []MachineType {
	return append([]MachineType(nil), v.payload.MachineTypes...)
}
func (v ProvisioningInventory) SubnetRanges() []SubnetRange {
	return append([]SubnetRange(nil), v.payload.SubnetRanges...)
}
func (v ProvisioningInventory) Firewalls() []FirewallRule { return cloneFirewalls(v.payload.Firewalls) }
func (v ProvisioningInventory) FreshAt(now time.Time) bool {
	_, offset := now.Zone()
	return v.revision != "" && v.payload.Exhaustive && !now.IsZero() && offset == 0 && !now.Before(v.payload.ObservedAt) && now.Before(v.payload.ValidUntil)
}

// ProvesAbsenceAt is restricted to listed kinds. Project-local bucket listing
// cannot prove absence in the provider's global bucket namespace.
func (v ProvisioningInventory) ProvesAbsenceAt(kind ResourceKind, name string, now time.Time) (bool, error) {
	if !v.FreshAt(now) || !slices.Contains(provisioningKinds, kind) || kind == ResourceBucket || name == "" || strings.TrimSpace(name) != name {
		return false, observationError("absence", "requires fresh in-scope evidence and one resource name")
	}
	for _, resource := range v.payload.Resources {
		if resource.Kind == kind && resource.Name == name {
			return false, nil
		}
	}
	return true, nil
}
