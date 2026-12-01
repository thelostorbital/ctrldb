// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

var instanceNamePattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func instanceResourcePath(prefix, path string) bool {
	return strings.HasPrefix(path, prefix) && instanceNamePattern.MatchString(strings.TrimPrefix(path, prefix))
}

// ValidateInstanceTransportBody limits the private SDK insert bridge to the
// reviewed single-node, private-IP shape. It does not establish approval,
// dependency custody, current permissions, or authority to dispatch.
func ValidateInstanceTransportBody(project, zone string, encoded []byte) bool {
	if project == "" || zone == "" || len(encoded) == 0 || len(encoded) > 64<<10 {
		return false
	}
	var body instanceInsertBody
	if json.Unmarshal(encoded, &body) != nil {
		return false
	}
	canonical, err := json.Marshal(body)
	machinePrefix := "projects/" + project + "/zones/" + zone + "/machineTypes/"
	if err != nil || !bytes.Equal(canonical, encoded) || !instanceNamePattern.MatchString(body.Name) ||
		!instanceResourcePath(machinePrefix, body.MachineType) ||
		body.CanIPForward || !body.DeletionProtection || body.Labels[config.LabelManagedBy] != config.LabelManagedByValue ||
		!instanceNamePattern.MatchString(body.Labels[config.LabelEnvironment]) || len(body.Tags.Items) != 1 ||
		!instanceNamePattern.MatchString(body.Tags.Items[0]) ||
		len(body.Disks) != 2 || len(body.NetworkInterfaces) != 1 || len(body.ServiceAccounts) != 1 {
		return false
	}
	diskSource := "projects/" + project + "/zones/" + zone + "/disks/"
	for i, disk := range body.Disks {
		if !instanceResourcePath(diskSource, disk.Source) || !instanceNamePattern.MatchString(disk.DeviceName) ||
			disk.Boot != (i == 0) || disk.AutoDelete || disk.Type != "PERSISTENT" || disk.Mode != "READ_WRITE" || disk.Interface != "SCSI" ||
			(i == 0 && (disk.Source != diskSource+body.Name+"-boot" || disk.DeviceName != body.Name+"-boot")) ||
			(i == 1 && (disk.Source == body.Disks[0].Source || disk.DeviceName == body.Disks[0].DeviceName)) {
			return false
		}
	}
	nic := body.NetworkInterfaces[0]
	address := net.ParseIP(nic.NetworkIP)
	cut := strings.LastIndexByte(zone, '-')
	if cut <= 0 {
		return false
	}
	if !instanceResourcePath("projects/"+project+"/global/networks/", nic.Network) ||
		!instanceResourcePath("projects/"+project+"/regions/"+zone[:cut]+"/subnetworks/", nic.Subnetwork) ||
		address == nil || address.To4() == nil || !address.IsPrivate() || nic.StackType != "IPV4_ONLY" ||
		nic.AccessConfigs == nil || len(nic.AccessConfigs) != 0 {
		return false
	}
	metadata := map[string]string{}
	for _, item := range body.Metadata.Items {
		if _, duplicate := metadata[item.Key]; duplicate {
			return false
		}
		metadata[item.Key] = item.Value
	}
	if len(metadata) != 5 || metadata["enable-oslogin"] != "TRUE" || metadata["block-project-ssh-keys"] != "TRUE" ||
		metadata["disable-legacy-endpoints"] != "TRUE" || metadata["serial-port-enable"] != "FALSE" {
		return false
	}
	// Only the exact reviewed first-boot script for this VM is admitted.
	announcement, ok := ParseBootAnnouncement(metadata["startup-script"])
	if !ok || announcement.Project != project || announcement.Zone != zone || announcement.Name != body.Name {
		return false
	}
	sa := body.ServiceAccounts[0]
	saName, domain, validEmail := strings.Cut(sa.Email, "@")
	if !validEmail || !instanceNamePattern.MatchString(saName) || domain != project+".iam.gserviceaccount.com" || len(sa.Scopes) != 1 ||
		sa.Scopes[0] != "https://www.googleapis.com/auth/cloud-platform" || !body.Scheduling.AutomaticRestart ||
		body.Scheduling.OnHostMaintenance != "MIGRATE" || body.Scheduling.Preemptible || body.Scheduling.ProvisioningModel != "STANDARD" ||
		!body.ShieldedInstanceConfig.SecureBoot || !body.ShieldedInstanceConfig.VTPM || !body.ShieldedInstanceConfig.Integrity ||
		body.ReservationAffinity.ConsumeReservationType != "NO_RESERVATION" {
		return false
	}
	return true
}

// InstanceCreationRequest contains reviewed instances.insert inputs, not
// execution authority. Dependencies must resolve to original creation receipts
// and be freshly revalidated; matching names alone never admit attachment.
type InstanceCreationRequest struct {
	CreationPermissions   []PermissionTarget `json:"creationPermissions"`
	Project               string             `json:"project"`
	Zone                  string             `json:"zone"`
	DependsOn             []string           `json:"dependsOn"`
	RequiredRevalidations []string           `json:"requiredRevalidations"`
	Body                  json.RawMessage    `json:"body"`
}
type instanceDisk struct {
	Source     string `json:"source"`
	DeviceName string `json:"deviceName"`
	Boot       bool   `json:"boot"`
	AutoDelete bool   `json:"autoDelete"`
	Type       string `json:"type"`
	Mode       string `json:"mode"`
	Interface  string `json:"interface"`
}
type instanceNIC struct {
	Network       string            `json:"network"`
	Subnetwork    string            `json:"subnetwork"`
	NetworkIP     string            `json:"networkIP"`
	StackType     string            `json:"stackType"`
	AccessConfigs []json.RawMessage `json:"accessConfigs"`
}
type instanceMetadataItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}
type instanceInsertBody struct {
	Name               string            `json:"name"`
	MachineType        string            `json:"machineType"`
	CanIPForward       bool              `json:"canIpForward"`
	DeletionProtection bool              `json:"deletionProtection"`
	Labels             map[string]string `json:"labels"`
	Tags               struct {
		Items []string `json:"items"`
	} `json:"tags"`
	Disks             []instanceDisk `json:"disks"`
	NetworkInterfaces []instanceNIC  `json:"networkInterfaces"`
	Metadata          struct {
		Items []instanceMetadataItem `json:"items"`
	} `json:"metadata"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	Scheduling struct {
		AutomaticRestart  bool   `json:"automaticRestart"`
		OnHostMaintenance string `json:"onHostMaintenance"`
		Preemptible       bool   `json:"preemptible"`
		ProvisioningModel string `json:"provisioningModel"`
	} `json:"scheduling"`
	ShieldedInstanceConfig struct {
		SecureBoot bool `json:"enableSecureBoot"`
		VTPM       bool `json:"enableVtpm"`
		Integrity  bool `json:"enableIntegrityMonitoring"`
	} `json:"shieldedInstanceConfig"`
	ReservationAffinity struct {
		ConsumeReservationType string `json:"consumeReservationType"`
	} `json:"reservationAffinity"`
}

func renderInstanceRequest(c config.ProvisioningConfiguration, disks []DiskCreationRequest) (*InstanceCreationRequest, error) {
	if c.Revision() == "" || len(disks) != 2 {
		return nil, rejected("instance disk prerequisites")
	}
	var manifest struct {
		Spec struct {
			Host struct {
				NetworkTag string `json:"networkTag"`
				DataDisk   struct {
					DeviceName string `json:"deviceName"`
				} `json:"dataDisk"`
			} `json:"host"`
			Failover struct {
				GCP struct {
					AutomaticRestart  bool   `json:"automaticRestart"`
					OnHostMaintenance string `json:"onHostMaintenance"`
				} `json:"gcpInvariants"`
			} `json:"failover"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil || !manifest.Spec.Failover.GCP.AutomaticRestart || manifest.Spec.Failover.GCP.OnHostMaintenance != "MIGRATE" {
		return nil, rejected("unsupported instance scheduling")
	}
	bootDevice := c.Instance() + "-boot"
	if bootDevice == manifest.Spec.Host.DataDisk.DeviceName {
		return nil, rejected("duplicate guest disk devices")
	}
	labels, err := config.ExpectedLabels(c.Environment(), c.Manifest().Identity().Metadata.Class)
	if err != nil {
		return nil, rejected("instance labels")
	}
	body := instanceInsertBody{Name: c.Instance(), MachineType: "projects/" + c.Project() + "/zones/" + c.Zone() + "/machineTypes/" + c.MachineType(), DeletionProtection: true, Labels: labels}
	body.Tags.Items = []string{manifest.Spec.Host.NetworkTag}
	for i, disk := range disks {
		var desired diskInsertBody
		if disk.Project != c.Project() || disk.Zone != c.Zone() || json.Unmarshal(disk.Body, &desired) != nil {
			return nil, rejected("instance disk scope")
		}
		expectedID, expectedName, device := "boot-disk", c.Instance()+"-boot", bootDevice
		if i == 1 {
			expectedID, expectedName, device = "data-disk", c.DataDisk(), manifest.Spec.Host.DataDisk.DeviceName
		}
		if disk.ResourceID != expectedID || desired.Name != expectedName {
			return nil, rejected("instance disk lineage")
		}
		body.Disks = append(body.Disks, instanceDisk{Source: "projects/" + c.Project() + "/zones/" + c.Zone() + "/disks/" + desired.Name, DeviceName: device, Boot: i == 0, Type: "PERSISTENT", Mode: "READ_WRITE", Interface: "SCSI"})
	}
	body.NetworkInterfaces = []instanceNIC{{Network: "projects/" + c.Project() + "/global/networks/" + c.Network(), Subnetwork: "projects/" + c.Project() + "/regions/" + c.Region() + "/subnetworks/" + c.Subnet(), NetworkIP: c.PrivateAddress(), StackType: "IPV4_ONLY", AccessConfigs: []json.RawMessage{}}}
	body.Metadata.Items = []instanceMetadataItem{{"enable-oslogin", "TRUE"}, {"block-project-ssh-keys", "TRUE"}, {"disable-legacy-endpoints", "TRUE"}, {"serial-port-enable", "FALSE"}}
	body.ServiceAccounts = append(body.ServiceAccounts, struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	}{c.HostServiceAccount(), []string{"https://www.googleapis.com/auth/cloud-platform"}})
	body.Scheduling.AutomaticRestart = true
	body.Scheduling.OnHostMaintenance = "MIGRATE"
	body.Scheduling.ProvisioningModel = "STANDARD"
	body.ShieldedInstanceConfig.SecureBoot = true
	body.ShieldedInstanceConfig.VTPM = true
	body.ShieldedInstanceConfig.Integrity = true
	body.ReservationAffinity.ConsumeReservationType = "NO_RESERVATION"
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, rejected("instance request encoding")
	}
	return &InstanceCreationRequest{CreationPermissions: instanceCreationPermissions(c), Project: c.Project(), Zone: c.Zone(), DependsOn: []string{"boot-disk", "data-disk", "network", "subnet", "address", "host-identity", "admin-firewall"}, RequiredRevalidations: []string{"original dependency incarnations and unused disk attachments", "reserved private address ownership and subnet binding", "host identity incarnation and least-privilege IAM", "project metadata contains no startup or shutdown scripts", "machine, image, Shielded VM and SCSI compatibility", "creation permissions, cost approval and uninterrupted ownership"}, Body: encoded}, nil
}

// InstanceRequest returns the exact VM body and dependencies in the current
// review. It conveys no execution or resource-attachment authority.
func (p Plan) InstanceRequest(at time.Time) (InstanceCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return InstanceCreationRequest{}, rejected("instance review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || wire.InstanceRequest == nil {
		return InstanceCreationRequest{}, rejected("instance review missing")
	}
	return *wire.InstanceRequest, nil
}

// ResourceRequest supplies the existing single-insert journal controller with
// the VM's exact location, dependencies and body; permissions remain in review.
func (r InstanceCreationRequest) ResourceRequest() ResourceCreationRequest {
	return ResourceCreationRequest{ResourceID: "instance", Collection: "instances", Project: r.Project, Zone: r.Zone, DependsOn: append([]string(nil), r.DependsOn...), Body: bytes.Clone(r.Body)}
}
