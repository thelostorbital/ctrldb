// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var ErrInvalidProvisioningConfiguration = errors.New("invalid single-node provisioning configuration")

// ProvisioningConfiguration retains the complete validated manifest along with
// its immutable infrastructure projection. It is input to discovery and planning,
// not provider evidence or mutation authorization.
type ProvisioningConfiguration struct {
	document          ManifestDocument
	wire              provisioningManifestWire
	revision          string
	planValidity      time.Duration
	monthlyCostMicros int64
}

type networkProvisioningWire struct {
	CIDR   string `json:"cidr"`
	Router string `json:"router"`
	NAT    string `json:"nat"`
}

type provisioningManifestWire struct {
	Spec struct {
		Control struct {
			StateBucket string `json:"stateBucket"`
		} `json:"control"`
		Policy struct {
			PlanValidity string      `json:"planValidity"`
			MonthlyCost  json.Number `json:"costCeilingUSDPerMonth"`
			EnforceCost  bool        `json:"enforceCostCeiling"`
		} `json:"policy"`
		GCP struct {
			Project      string                   `json:"project"`
			Region       string                   `json:"region"`
			Zone         string                   `json:"zone"`
			Network      string                   `json:"network"`
			Subnet       string                   `json:"subnet"`
			Provisioning *networkProvisioningWire `json:"networkProvisioning"`
			SharedVPC    struct {
				HostProject *string `json:"hostProject"`
			} `json:"sharedVpc"`
		} `json:"gcp"`
		Host struct {
			Members []struct {
				Name    string `json:"name"`
				Ordinal int    `json:"ordinal"`
				Zone    string `json:"zone"`
			} `json:"members"`
			MachineType    string `json:"machineType"`
			ServiceAccount string `json:"serviceAccount"`
			DataDisk       struct {
				Name         string   `json:"name"`
				Scope        string   `json:"scope"`
				ReplicaZones []string `json:"replicaZones"`
				Filesystem   string   `json:"filesystem"`
				SizeGiB      int64    `json:"sizeGiB"`
			} `json:"dataDisk"`
			PrivateAddress struct {
				Name string `json:"name"`
				IP   string `json:"ip"`
			} `json:"privateAddress"`
		} `json:"host"`
		Topology struct {
			Current    string `json:"current"`
			Target     string `json:"target"`
			HomeRegion string `json:"homeRegion"`
			Members    []struct {
				Region   string `json:"region"`
				Zone     string `json:"zone"`
				Votes    int    `json:"votes"`
				Priority int    `json:"priority"`
			} `json:"members"`
		} `json:"topology"`
		MongoDB struct {
			Topology string `json:"topology"`
		} `json:"mongodb"`
		PBM struct {
			Backup struct {
				Schedule struct {
					Time          string `json:"time"`
					Timezone      string `json:"timezone"`
					JitterMinutes int    `json:"jitterMinutes"`
				} `json:"schedule"`
			} `json:"backup"`
			Verification struct {
				Network struct {
					Subnet string `json:"subnet"`
					CIDR   string `json:"cidr"`
				} `json:"network"`
			} `json:"verification"`
		} `json:"pbm"`
		TestIsolation *struct {
			Network struct {
				VPC  string `json:"vpc"`
				CIDR string `json:"cidr"`
			} `json:"network"`
		} `json:"testIsolation"`
	} `json:"spec"`
}

// ProvisioningConfigurationFromManifest repeats schema and policy validation so
// syntax-only manifest readers cannot bypass the provisioning boundary. All
// target identities are explicit manifest values; the test harness is not used.
func ProvisioningConfigurationFromManifest(document ManifestDocument) (ProvisioningConfiguration, error) {
	if err := ValidateManifestPolicy(document); err != nil {
		return ProvisioningConfiguration{}, err
	}
	var wire provisioningManifestWire
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		return ProvisioningConfiguration{}, provisioningError("manifest projection")
	}
	if err := validateProvisioningNames(document.Identity(), wire); err != nil {
		return ProvisioningConfiguration{}, err
	}
	if err := validateProvisioningShape(wire); err != nil {
		return ProvisioningConfiguration{}, err
	}
	seconds, ok := durationSeconds(wire.Spec.Policy.PlanValidity)
	if !ok || !seconds.IsInt64() || seconds.Sign() <= 0 || seconds.Int64() > int64(time.Duration(1<<63-1)/time.Second) {
		return ProvisioningConfiguration{}, provisioningError("plan validity")
	}
	validity := time.Duration(seconds.Int64()) * time.Second
	cost, err := deploymentCostCeilingMicros(wire.Spec.Policy.MonthlyCost)
	if err != nil {
		return ProvisioningConfiguration{}, err
	}
	encoded := document.JSON()
	sum := sha256.Sum256(encoded)
	return ProvisioningConfiguration{document: ManifestDocument{identity: document.Identity(), normalizedJSON: encoded}, wire: wire, revision: hex.EncodeToString(sum[:]), planValidity: validity, monthlyCostMicros: cost}, nil
}

func validateProvisioningNames(identity ManifestIdentity, wire provisioningManifestWire) error {
	labels, err := ExpectedLabels(identity.Metadata.Name, identity.Metadata.Class)
	if err != nil {
		return provisioningError("resource namespace")
	}
	s := wire.Spec
	names := []string{s.GCP.Network, s.GCP.Subnet, s.Host.DataDisk.Name, s.Host.PrivateAddress.Name}
	if s.GCP.Provisioning != nil {
		names = append(names, s.GCP.Provisioning.Router, s.GCP.Provisioning.NAT)
	}
	for _, member := range s.Host.Members {
		names = append(names, member.Name)
	}
	account, _, _ := strings.Cut(s.Host.ServiceAccount, "@")
	names = append(names, account)
	for _, name := range names {
		if err := ValidateGeneratedResource(GeneratedResource{Name: name, Labels: labels}, identity.Metadata.Name, identity.Metadata.Class); err != nil {
			return provisioningError("new resources must use the environment's reserved namespace")
		}
	}
	return nil
}

func validateProvisioningShape(wire provisioningManifestWire) error {
	s := wire.Spec
	if s.GCP.SharedVPC.HostProject != nil {
		return provisioningError("shared VPC is unsupported")
	}
	if s.GCP.Provisioning == nil {
		return provisioningError("spec.gcp.networkProvisioning is required for new deployment")
	}
	if s.MongoDB.Topology != "single-member" || s.Topology.Current != "single-member" || s.Topology.Target != "single-member" || len(s.Host.Members) != 1 || len(s.Topology.Members) != 1 {
		return provisioningError("exactly one replica-set member is required")
	}
	host, topology := s.Host.Members[0], s.Topology.Members[0]
	if host.Ordinal != 1 || host.Zone != s.GCP.Zone || topology.Zone != s.GCP.Zone || topology.Region != s.GCP.Region || s.Topology.HomeRegion != s.GCP.Region || regionFromZone(s.GCP.Zone) != s.GCP.Region || topology.Votes != 1 || topology.Priority != 1 {
		return provisioningError("member identity and location must match the selected zone and region")
	}
	if s.Host.DataDisk.Scope != "zonal" || len(s.Host.DataDisk.ReplicaZones) != 0 || s.Host.DataDisk.Filesystem != "xfs" {
		return provisioningError("a zonal XFS data disk is required")
	}
	if !serviceAccountBelongsToProject(s.Host.ServiceAccount, s.GCP.Project) {
		return provisioningError("host identity must belong to the selected project")
	}
	// The host backup timer runs in UTC; a delay beyond an hour would let the
	// daily run drift toward the next one.
	schedule := s.PBM.Backup.Schedule
	if schedule.Timezone != "UTC" || !backupClockTime.MatchString(schedule.Time) || schedule.JitterMinutes < 0 || schedule.JitterMinutes > MaxBackupJitterMinutes {
		return provisioningError("spec.pbm.backup.schedule must use timezone UTC, an HH:MM time and jitterMinutes from 0 to 60")
	}
	return validateProvisioningNetwork(wire)
}

func validateProvisioningNetwork(wire provisioningManifestWire) error {
	s := wire.Spec
	network := s.GCP.Provisioning
	if network == nil {
		return nil
	}
	if s.GCP.SharedVPC.HostProject != nil {
		return provisioningError("shared VPC network creation is unsupported")
	}
	prefix, valid := canonicalPrivateIPv4Prefix(network.CIDR)
	if !valid || prefix.Bits() > 29 {
		return provisioningError("network CIDR must be a canonical private IPv4 range with usable host addresses")
	}
	address, err := netip.ParseAddr(s.Host.PrivateAddress.IP)
	if err != nil || !usablePrimaryIPv4(prefix, address) {
		return provisioningError("private address must be usable within the primary subnet")
	}
	restore, valid := canonicalPrivateIPv4Prefix(s.PBM.Verification.Network.CIDR)
	if !valid || prefixesOverlap(prefix, restore) || s.GCP.Subnet == s.PBM.Verification.Network.Subnet {
		return provisioningError("deployment and restore subnets must be distinct and non-overlapping")
	}
	if s.TestIsolation != nil {
		test, valid := canonicalPrivateIPv4Prefix(s.TestIsolation.Network.CIDR)
		if !valid || prefixesOverlap(prefix, test) || s.GCP.Network == s.TestIsolation.Network.VPC {
			return provisioningError("deployment and test networks must be distinct and non-overlapping")
		}
	}
	return nil
}

// GCP reserves the first two and final two addresses of a primary IPv4 range.
func usablePrimaryIPv4(prefix netip.Prefix, address netip.Addr) bool {
	if !address.Is4() || !prefix.Contains(address) {
		return false
	}
	base, candidate := prefix.Addr().As4(), address.As4()
	offset := uint64(binary.BigEndian.Uint32(candidate[:])) - uint64(binary.BigEndian.Uint32(base[:]))
	size := uint64(1) << (32 - prefix.Bits())
	return offset >= 2 && offset < size-2
}

func provisioningError(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidProvisioningConfiguration, reason)
}

func (c ProvisioningConfiguration) Manifest() ManifestDocument {
	return ManifestDocument{identity: c.document.Identity(), normalizedJSON: c.document.JSON()}
}
func (c ProvisioningConfiguration) Revision() string      { return c.revision }
func (c ProvisioningConfiguration) ControlBucket() string { return c.wire.Spec.Control.StateBucket }

func (c ProvisioningConfiguration) Environment() string { return c.document.Identity().Metadata.Name }
func (c ProvisioningConfiguration) Project() string     { return c.wire.Spec.GCP.Project }
func (c ProvisioningConfiguration) Region() string      { return c.wire.Spec.GCP.Region }
func (c ProvisioningConfiguration) Zone() string        { return c.wire.Spec.GCP.Zone }
func (c ProvisioningConfiguration) Network() string     { return c.wire.Spec.GCP.Network }
func (c ProvisioningConfiguration) Subnet() string      { return c.wire.Spec.GCP.Subnet }
func (c ProvisioningConfiguration) NetworkCIDR() string {
	if c.wire.Spec.GCP.Provisioning == nil {
		return ""
	}
	return c.wire.Spec.GCP.Provisioning.CIDR
}
func (c ProvisioningConfiguration) Router() string {
	if c.wire.Spec.GCP.Provisioning == nil {
		return ""
	}
	return c.wire.Spec.GCP.Provisioning.Router
}
func (c ProvisioningConfiguration) NAT() string {
	if c.wire.Spec.GCP.Provisioning == nil {
		return ""
	}
	return c.wire.Spec.GCP.Provisioning.NAT
}
func (c ProvisioningConfiguration) Instance() string {
	if len(c.wire.Spec.Host.Members) != 1 {
		return ""
	}
	return c.wire.Spec.Host.Members[0].Name
}
func (c ProvisioningConfiguration) MachineType() string    { return c.wire.Spec.Host.MachineType }
func (c ProvisioningConfiguration) DataDisk() string       { return c.wire.Spec.Host.DataDisk.Name }
func (c ProvisioningConfiguration) DataDiskGiB() int64     { return c.wire.Spec.Host.DataDisk.SizeGiB }
func (c ProvisioningConfiguration) PrivateAddress() string { return c.wire.Spec.Host.PrivateAddress.IP }
func (c ProvisioningConfiguration) AddressName() string    { return c.wire.Spec.Host.PrivateAddress.Name }
func (c ProvisioningConfiguration) HostServiceAccount() string {
	return c.wire.Spec.Host.ServiceAccount
}

func (c ProvisioningConfiguration) PlanValidity() time.Duration { return c.planValidity }

// MaxBackupJitterMinutes bounds the randomized delay of the daily backup.
const MaxBackupJitterMinutes = 60

var backupClockTime = regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):[0-5][0-9]$`)

// BackupSchedule is the daily scheduled base backup time (HH:MM, UTC) and its
// randomized delay in minutes.
func (c ProvisioningConfiguration) BackupSchedule() (string, int) {
	return c.wire.Spec.PBM.Backup.Schedule.Time, c.wire.Spec.PBM.Backup.Schedule.JitterMinutes
}

// MonthlyCostCeilingMicros returns a conservative integral micro-USD ceiling.
// Fractional micro-USD is rounded down so projection never increases a limit.
// It is a policy value, not an estimate, reservation or provider budget control.
func (c ProvisioningConfiguration) MonthlyCostCeilingMicros() int64 { return c.monthlyCostMicros }
func (c ProvisioningConfiguration) EnforceCostCeiling() bool        { return c.wire.Spec.Policy.EnforceCost }
func deploymentCostCeilingMicros(value json.Number) (int64, error) {
	text := value.String()
	// Bound exponent expansion before big.Rat parsing. Input already comes from
	// schema-validated JSON; this bound prevents oversized numeric work here.
	if len(text) == 0 || len(text) > 64 || !json.Valid([]byte(text)) {
		return 0, provisioningError("monthly cost ceiling")
	}
	if index := strings.IndexAny(text, "eE"); index >= 0 {
		exponent, ok := new(big.Int).SetString(text[index+1:], 10)
		if !ok || !exponent.IsInt64() || exponent.Int64() < -64 || exponent.Int64() > 64 {
			return 0, provisioningError("monthly cost exponent")
		}
	}
	amount, ok := new(big.Rat).SetString(text)
	if !ok || amount.Sign() < 0 {
		return 0, provisioningError("monthly cost ceiling")
	}
	amount.Mul(amount, big.NewRat(1_000_000, 1))
	micros := new(big.Int).Quo(amount.Num(), amount.Denom())
	if !micros.IsInt64() {
		return 0, provisioningError("monthly cost ceiling exceeds supported precision")
	}
	return micros.Int64(), nil
}
