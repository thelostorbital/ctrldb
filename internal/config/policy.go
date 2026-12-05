// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

var (
	// ErrManifestPolicyViolation marks a structurally valid manifest that
	// violates a local policy invariant.
	ErrManifestPolicyViolation = errors.New("manifest policy violation")
	// ErrManifestPolicyUnavailable marks an internal failure to inspect a
	// previously normalized manifest.
	ErrManifestPolicyUnavailable = errors.New("manifest policy unavailable")
)

// ManifestPolicyViolation identifies one failed configuration rule without
// retaining or rendering manifest values.
type ManifestPolicyViolation struct {
	Rule string
	Path string
}

// ManifestPolicyError contains deterministic, value-free policy violations.
type ManifestPolicyError struct {
	violations []ManifestPolicyViolation
}

// Error implements error using only fixed rule identifiers and safe paths.
func (err *ManifestPolicyError) Error() string {
	parts := make([]string, 0, len(err.violations))
	for _, violation := range err.violations {
		parts = append(parts, violation.Rule+" at "+violation.Path)
	}
	if len(parts) == 1 {
		return "manifest policy violation: " + parts[0]
	}
	return "manifest policy violations: " + strings.Join(parts, ", ")
}

// Unwrap allows errors.Is(err, ErrManifestPolicyViolation).
func (err *ManifestPolicyError) Unwrap() error {
	return ErrManifestPolicyViolation
}

// Violations returns a copy of the deterministically ordered violations.
func (err *ManifestPolicyError) Violations() []ManifestPolicyViolation {
	return append([]ManifestPolicyViolation(nil), err.violations...)
}

// ValidateManifestPolicy validates the local, resource-independent E5 policy
// invariants. Checks that require live GCP state belong to discovery.
func ValidateManifestPolicy(document ManifestDocument) error {
	if err := ValidateManifestSchema(document); err != nil {
		return err
	}
	return validateManifestPolicy(document)
}

func validateManifestPolicy(document ManifestDocument) error {
	var manifest manifestPolicyWire
	if err := json.Unmarshal(document.JSON(), &manifest); err != nil {
		return ErrManifestPolicyUnavailable
	}

	violations := make([]ManifestPolicyViolation, 0)
	validateClassPolicy(manifest, &violations)
	validateResidencyPolicy(manifest, &violations)
	validateVerificationNetworkPolicy(manifest, &violations)
	validateProtectionIdentityPolicy(manifest, &violations)
	validateHarnessNamespacePolicy(manifest, &violations)
	var provisioning provisioningManifestWire
	if err := json.Unmarshal(document.JSON(), &provisioning); err != nil {
		return ErrManifestPolicyUnavailable
	}
	if err := validateProvisioningNetwork(provisioning); err != nil {
		return err
	}
	if len(violations) == 0 {
		return nil
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Rule == violations[j].Rule {
			return violations[i].Path < violations[j].Path
		}
		return violations[i].Rule < violations[j].Rule
	})
	violations = compactPolicyViolations(violations)
	return &ManifestPolicyError{violations: violations}
}

type manifestPolicyWire struct {
	Metadata struct {
		Class domain.EnvironmentClass `json:"class"`
	} `json:"metadata"`
	Spec struct {
		GCP struct {
			Project string `json:"project"`
			Region  string `json:"region"`
			Zone    string `json:"zone"`
			Network string `json:"network"`
		} `json:"gcp"`
		Host struct {
			NetworkTag     string `json:"networkTag"`
			ServiceAccount string `json:"serviceAccount"`
			Members        []struct {
				Zone string `json:"zone"`
			} `json:"members"`
			DataDisk struct {
				ReplicaZones []string `json:"replicaZones"`
			} `json:"dataDisk"`
			SecretsEscrow struct {
				ReplicationRegions []string `json:"replicationRegions"`
			} `json:"secretsEscrow"`
		} `json:"host"`
		Topology struct {
			HomeRegion string `json:"homeRegion"`
			Members    []struct {
				Zone   string `json:"zone"`
				Region string `json:"region"`
			} `json:"members"`
		} `json:"topology"`
		PBM struct {
			Replication struct {
				Regions                []string `json:"regions"`
				TransferServiceAccount string   `json:"transferServiceAccount"`
			} `json:"replication"`
			Verification struct {
				Network struct {
					VPC  string `json:"vpc"`
					CIDR string `json:"cidr"`
					Tag  string `json:"tag"`
				} `json:"network"`
			} `json:"verification"`
		} `json:"pbm"`
		Access struct {
			Profiles []struct {
				Sources []struct {
					Value string `json:"value"`
				} `json:"sources"`
			} `json:"profiles"`
		} `json:"access"`
		Policy struct {
			DataDestructiveCoolingOff string `json:"dataDestructiveCoolingOff"`
			PlanValidity              string `json:"planValidity"`
			Overrides                 struct {
				Acknowledged bool `json:"acknowledged"`
			} `json:"overrides"`
			Residency []string `json:"residency"`
		} `json:"policy"`
		TestIsolation *struct {
			NamePrefix string `json:"namePrefix"`
			Network    struct {
				VPC    string `json:"vpc"`
				Subnet string `json:"subnet"`
				NAT    string `json:"nat"`
				CIDR   string `json:"cidr"`
			} `json:"network"`
		} `json:"testIsolation"`
	} `json:"spec"`
}

func validateClassPolicy(manifest manifestPolicyWire, violations *[]ManifestPolicyViolation) {
	coolingOff, ok := durationSeconds(manifest.Spec.Policy.DataDestructiveCoolingOff)
	if !ok {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-02", Path: "/spec/policy/dataDestructiveCoolingOff"})
		return
	}
	planValidity, ok := durationSeconds(manifest.Spec.Policy.PlanValidity)
	if !ok {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-02", Path: "/spec/policy/planValidity"})
		return
	}

	minimumCoolingOff := classCoolingOffSeconds(manifest.Metadata.Class)
	if coolingOff.Cmp(minimumCoolingOff) < 0 && !manifest.Spec.Policy.Overrides.Acknowledged {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-02", Path: "/spec/policy/dataDestructiveCoolingOff"})
	}

	minimumValidity := new(big.Int).Add(new(big.Int).Set(coolingOff), big.NewInt(30*60))
	if planValidity.Cmp(minimumValidity) < 0 {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-02", Path: "/spec/policy/planValidity"})
	}
}

func validateResidencyPolicy(manifest manifestPolicyWire, violations *[]ManifestPolicyViolation) {
	allowed := make(map[string]struct{}, len(manifest.Spec.Policy.Residency))
	for _, region := range manifest.Spec.Policy.Residency {
		allowed[region] = struct{}{}
	}

	requireRegion(allowed, manifest.Spec.GCP.Region, "/spec/gcp/region", violations)
	requireZoneRegion(allowed, manifest.Spec.GCP.Zone, "/spec/gcp/zone", violations)
	if regionFromZone(manifest.Spec.GCP.Zone) != manifest.Spec.GCP.Region {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-09", Path: "/spec/gcp/zone"})
	}
	requireRegion(allowed, manifest.Spec.Topology.HomeRegion, "/spec/topology/homeRegion", violations)

	for index, member := range manifest.Spec.Host.Members {
		requireZoneRegion(allowed, member.Zone, indexedPath("/spec/host/members", index, "zone"), violations)
	}
	for index, zone := range manifest.Spec.Host.DataDisk.ReplicaZones {
		requireZoneRegion(allowed, zone, indexedPath("/spec/host/dataDisk/replicaZones", index, ""), violations)
	}
	for index, region := range manifest.Spec.Host.SecretsEscrow.ReplicationRegions {
		requireRegion(allowed, region, indexedPath("/spec/host/secretsEscrow/replicationRegions", index, ""), violations)
	}
	for index, member := range manifest.Spec.Topology.Members {
		zonePath := indexedPath("/spec/topology/members", index, "zone")
		requireZoneRegion(allowed, member.Zone, zonePath, violations)
		if member.Region != "" {
			regionPath := indexedPath("/spec/topology/members", index, "region")
			requireRegion(allowed, member.Region, regionPath, violations)
			if member.Region != regionFromZone(member.Zone) {
				*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-09", Path: regionPath})
			}
		}
	}
	for index, region := range manifest.Spec.PBM.Replication.Regions {
		requireRegion(allowed, region, indexedPath("/spec/pbm/replication/regions", index, ""), violations)
	}
}

func validateVerificationNetworkPolicy(manifest manifestPolicyWire, violations *[]ManifestPolicyViolation) {
	network := manifest.Spec.PBM.Verification.Network
	if network.VPC != manifest.Spec.GCP.Network {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: "/spec/pbm/verification/network/vpc"})
	}
	if network.Tag == manifest.Spec.Host.NetworkTag {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: "/spec/pbm/verification/network/tag"})
	}
	for profileIndex, profile := range manifest.Spec.Access.Profiles {
		for sourceIndex, source := range profile.Sources {
			if source.Value == network.Tag {
				path := indexedPath("/spec/access/profiles", profileIndex, "sources") + "/" + strconv.Itoa(sourceIndex) + "/value"
				*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: path})
			}
		}
	}

	verificationCIDR, ok := canonicalPrivateIPv4Prefix(network.CIDR)
	if !ok {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: "/spec/pbm/verification/network/cidr"})
	}
	if manifest.Spec.TestIsolation == nil {
		return
	}
	testPath := "/spec/testIsolation/network/cidr"
	testCIDR, testOK := canonicalPrivateIPv4Prefix(manifest.Spec.TestIsolation.Network.CIDR)
	if !testOK {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: testPath})
	}
	if ok && testOK && prefixesOverlap(verificationCIDR, testCIDR) {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-16", Path: testPath})
	}
}

func validateProtectionIdentityPolicy(manifest manifestPolicyWire, violations *[]ManifestPolicyViolation) {
	const hostPath = "/spec/host/serviceAccount"
	const transferPath = "/spec/pbm/replication/transferServiceAccount"

	hostAccount := manifest.Spec.Host.ServiceAccount
	transferAccount := manifest.Spec.PBM.Replication.TransferServiceAccount
	if !serviceAccountBelongsToProject(hostAccount, manifest.Spec.GCP.Project) {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-20", Path: hostPath})
	}
	if !serviceAccountBelongsToProject(transferAccount, manifest.Spec.GCP.Project) {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-20", Path: transferPath})
	}
	if hostAccount == transferAccount {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-20", Path: transferPath})
	}
}

func canonicalPrivateIPv4Prefix(value string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return netip.Prefix{}, false
	}
	privateRanges := [...]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	for _, privateRange := range privateRanges {
		if prefix.Bits() >= privateRange.Bits() && privateRange.Contains(prefix.Addr()) {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

func prefixesOverlap(first, second netip.Prefix) bool {
	return first.Contains(second.Addr()) || second.Contains(first.Addr())
}

func serviceAccountBelongsToProject(account, project string) bool {
	const suffix = ".iam.gserviceaccount.com"
	at := strings.LastIndexByte(account, '@')
	if at < 1 {
		return false
	}
	domain := account[at+1:]
	if !strings.HasSuffix(domain, suffix) {
		return false
	}
	return strings.TrimSuffix(domain, suffix) == project
}

func requireRegion(allowed map[string]struct{}, region, path string, violations *[]ManifestPolicyViolation) {
	if _, ok := allowed[region]; !ok {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-09", Path: path})
	}
}

func requireZoneRegion(allowed map[string]struct{}, zone, path string, violations *[]ManifestPolicyViolation) {
	requireRegion(allowed, regionFromZone(zone), path, violations)
}

func regionFromZone(zone string) string {
	separator := strings.LastIndexByte(zone, '-')
	if separator < 0 {
		return ""
	}
	return zone[:separator]
}

func indexedPath(base string, index int, field string) string {
	path := base + "/" + strconv.Itoa(index)
	if field != "" {
		path += "/" + field
	}
	return path
}

func durationSeconds(value string) (*big.Int, bool) {
	if len(value) < 2 {
		return nil, false
	}
	multiplier := int64(0)
	switch value[len(value)-1] {
	case 's':
		multiplier = 1
	case 'm':
		multiplier = 60
	case 'h':
		multiplier = 60 * 60
	case 'd':
		multiplier = 24 * 60 * 60
	default:
		return nil, false
	}
	amount, ok := new(big.Int).SetString(value[:len(value)-1], 10)
	if !ok || amount.Sign() < 0 {
		return nil, false
	}
	return amount.Mul(amount, big.NewInt(multiplier)), true
}

func classCoolingOffSeconds(class domain.EnvironmentClass) *big.Int {
	minutes := int64(0)
	switch class {
	case domain.EnvironmentProduction:
		minutes = 10
	case domain.EnvironmentStaging:
		minutes = 5
	}
	return big.NewInt(minutes * 60)
}

func compactPolicyViolations(values []ManifestPolicyViolation) []ManifestPolicyViolation {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func validateHarnessNamespacePolicy(manifest manifestPolicyWire, violations *[]ManifestPolicyViolation) {
	isolation := manifest.Spec.TestIsolation
	if isolation == nil {
		return
	}
	names, err := NamesForHarnessPrefix(isolation.NamePrefix)
	if err != nil || isolation.Network.VPC != names.VPC || isolation.Network.NAT != names.NAT ||
		!strings.HasPrefix(isolation.Network.Subnet, isolation.NamePrefix) {
		*violations = append(*violations, ManifestPolicyViolation{Rule: "CFG-HARNESS-NAMESPACE", Path: "/spec/testIsolation/network"})
	}
}
