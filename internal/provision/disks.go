// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/config"
)

// DiskCreationRequest is review data for one separate disks.insert. A request
// body is not dispatch authority. The executor must journal intent, verify
// absence/permissions/ownership, retain insert-operation identity and read back
// the original disk incarnation before using it or deriving cleanup custody.
type DiskCreationRequest struct {
	CreationPermissions []PermissionTarget    `json:"creationPermissions"`
	ResourceID          string                `json:"resourceId"`
	Project             string                `json:"project"`
	Zone                string                `json:"zone"`
	Body                json.RawMessage       `json:"body"`
	ExpectedImage       *DiskImageExpectation `json:"expectedImage,omitempty"`
}

// The API's sourceImageId is output-only. Therefore the exact source incarnation
// must be checked before insert AND against disk.sourceImageId after creation;
// a name-only source readback can never establish the approved image was used.
type DiskImageExpectation struct {
	Source    string    `json:"source"`
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
}
type diskInsertBody struct {
	Name        string            `json:"name"`
	SizeGb      string            `json:"sizeGb"`
	Type        string            `json:"type"`
	SourceImage string            `json:"sourceImage,omitempty"`
	Labels      map[string]string `json:"labels"`
}

func renderDiskRequests(c config.ProvisioningConfiguration, account string, image json.RawMessage, at time.Time) ([]DiskCreationRequest, error) {
	request, err := BootImageRequest(c, account)
	if err != nil {
		return nil, err
	}
	if _, err := bootreview.InspectImage(image, request, at); err != nil {
		return nil, rejected("disk image evidence")
	}
	var pin struct {
		ImageProject string `json:"imageProject"`
		Image        struct {
			ID        string    `json:"id"`
			Name      string    `json:"name"`
			CreatedAt time.Time `json:"creationTimestamp"`
		} `json:"image"`
	}
	if json.Unmarshal(image, &pin) != nil {
		return nil, rejected("disk image projection")
	}
	var wire struct {
		Spec struct {
			Host struct {
				BootDisk struct {
					SizeGiB int64  `json:"sizeGiB"`
					Type    string `json:"type"`
				} `json:"bootDisk"`
				DataDisk struct {
					Type string `json:"type"`
				} `json:"dataDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &wire) != nil {
		return nil, rejected("disk manifest projection")
	}
	labels, err := config.ExpectedLabels(c.Environment(), c.Manifest().Identity().Metadata.Class)
	if err != nil {
		return nil, rejected("disk ownership labels")
	}
	source := "projects/" + pin.ImageProject + "/global/images/" + pin.Image.Name
	var result []DiskCreationRequest
	for _, disk := range []struct {
		id, name, kind string
		size           int64
		source         string
	}{
		{"boot-disk", c.Instance() + "-boot", wire.Spec.Host.BootDisk.Type, wire.Spec.Host.BootDisk.SizeGiB, source},
		{"data-disk", c.DataDisk(), wire.Spec.Host.DataDisk.Type, c.DataDiskGiB(), ""},
	} {
		if disk.size <= 0 || (disk.kind != "pd-balanced" && disk.kind != "pd-ssd" && disk.kind != "pd-standard") {
			return nil, rejected("unsupported zonal persistent disk profile")
		}
		if err := config.ValidateGeneratedResource(config.GeneratedResource{Name: disk.name, Labels: labels}, c.Environment(), c.Manifest().Identity().Metadata.Class); err != nil {
			return nil, rejected("disk namespace")
		}
		body, err := json.Marshal(diskInsertBody{disk.name, strconv.FormatInt(disk.size, 10), "projects/" + c.Project() + "/zones/" + c.Zone() + "/diskTypes/" + disk.kind, disk.source, labels})
		if err != nil {
			return nil, rejected("disk request encoding")
		}
		item := DiskCreationRequest{ResourceID: disk.id, Project: c.Project(), Zone: c.Zone(), Body: body}
		if disk.source != "" {
			item.ExpectedImage = &DiskImageExpectation{source, pin.Image.ID, pin.Image.CreatedAt}
		}
		item.CreationPermissions = diskCreationPermissions(c, disk.id, item.ExpectedImage)
		if len(item.CreationPermissions) == 0 {
			return nil, rejected("disk permission scope")
		}
		result = append(result, item)
	}
	if c.Instance()+"-boot" == c.DataDisk() {
		return nil, rejected("boot and data disks collide")
	}
	return result, nil
}

// DiskRequest returns a detached exact request from a current review. It grants
// no approval, provider permission, absence evidence or creation custody.
func (p Plan) DiskRequest(id string, at time.Time) (DiskCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" || (id != "boot-disk" && id != "data-disk") {
		return DiskCreationRequest{}, rejected("disk review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil {
		return DiskCreationRequest{}, rejected("disk review document")
	}
	for _, request := range wire.DiskRequests {
		if request.ResourceID == id {
			return request, nil
		}
	}
	return DiskCreationRequest{}, rejected("disk review missing")
}
