// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// ProvisionedDiskObservation describes a freshly read, unattached original
// disk. The controller must supply the exact reviewed request and identity from
// its insert receipt. This observation cannot establish creation custody,
// permission, approval, or exclusivity against another attaching actor.
type ProvisionedDiskObservation struct {
	data                   []byte
	binding                string
	observedAt, validUntil time.Time
}

func (o ProvisionedDiskObservation) JSON() []byte { return bytes.Clone(o.data) }
func (o ProvisionedDiskObservation) Matches(account string, request provision.DiskCreationRequest, identity ComputeIdentity, now time.Time) bool {
	binding, _, err := provisionedDiskInputs(account, request, identity, now)
	return err == nil && len(o.data) > 0 && binding == o.binding && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

type provisionedDiskBody struct {
	Name        string            `json:"name"`
	SizeGb      string            `json:"sizeGb"`
	Type        string            `json:"type"`
	SourceImage string            `json:"sourceImage,omitempty"`
	Labels      map[string]string `json:"labels"`
}
type provisionedDiskWire struct {
	hostComputeWire
	SizeGb            string            `json:"sizeGb"`
	Type              string            `json:"type"`
	SourceImage       string            `json:"sourceImage,omitempty"`
	SourceImageID     string            `json:"sourceImageId,omitempty"`
	Labels            map[string]string `json:"labels"`
	Users             []string          `json:"users,omitempty"`
	SourceSnapshot    string            `json:"sourceSnapshot,omitempty"`
	SourceDisk        string            `json:"sourceDisk,omitempty"`
	DiskEncryptionKey json.RawMessage   `json:"diskEncryptionKey,omitempty"`
	ResourcePolicies  []string          `json:"resourcePolicies,omitempty"`
}

const provisionedDiskProjection = "id,name,selfLink,zone,creationTimestamp,status,sizeGb,type,sourceImage,sourceImageId,labels,users,sourceSnapshot,sourceDisk,diskEncryptionKey,resourcePolicies"

func provisionedDiskInputs(account string, r provision.DiskCreationRequest, id ComputeIdentity, now time.Time) (string, provisionedDiskBody, error) {
	fail := func() (string, provisionedDiskBody, error) { return "", provisionedDiskBody{}, errInvalidJSON }
	var body provisionedDiskBody
	if !accountPattern.MatchString(account) || !iamProjectIDPattern.MatchString(r.Project) || !hostDiskZonePattern.MatchString(r.Zone) || !networkNamePattern.MatchString(id.Name) || !validNetworkID(id.ID) || id.CreatedAt.IsZero() || now.IsZero() || id.CreatedAt.After(now) || decodeNetworkProviderJSON(r.Body, &body) != nil {
		return fail()
	}
	canonical, err := json.Marshal(body)
	if err != nil || !bytes.Equal(canonical, r.Body) || body.Name != id.Name || len(body.Labels) == 0 {
		return fail()
	}
	size, err := strconv.ParseInt(body.SizeGb, 10, 64)
	if err != nil || size <= 0 || strconv.FormatInt(size, 10) != body.SizeGb {
		return fail()
	}
	prefix := "projects/" + r.Project + "/zones/" + r.Zone + "/diskTypes/"
	if body.Type != prefix+"pd-balanced" && body.Type != prefix+"pd-ssd" && body.Type != prefix+"pd-standard" {
		return fail()
	}
	switch r.ResourceID {
	case "boot-disk":
		image := r.ExpectedImage
		if image == nil || !validNetworkID(image.ID) || image.CreatedAt.IsZero() || image.CreatedAt.After(id.CreatedAt) || image.Source != body.SourceImage || !validImageSource(image.Source) {
			return fail()
		}
	case "data-disk":
		if r.ExpectedImage != nil || body.SourceImage != "" {
			return fail()
		}
	default:
		return fail()
	}
	data, err := json.Marshal(struct {
		Account  string
		Request  provision.DiskCreationRequest
		Identity ComputeIdentity
	}{account, r, id})
	if err != nil {
		return fail()
	}
	return backupHash(data), body, nil
}

func validImageSource(source string) bool {
	// Only the relative Compute image path emitted by the plan is supported.
	parts := strings.Split(source, "/")
	if len(parts) != 5 || parts[0] != "projects" || parts[2] != "global" || parts[3] != "images" {
		return false
	}
	project, name := parts[1], parts[4]
	return iamProjectIDPattern.MatchString(project) && networkNamePattern.MatchString(name)
}

func matchProvisionedDisk(raw []byte, r provision.DiskCreationRequest, id ComputeIdentity, body provisionedDiskBody) ([]byte, error) {
	var w provisionedDiskWire
	if decodeNetworkProviderJSON(raw, &w) != nil {
		return nil, errInvalidJSON
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, errInvalidJSON
	}
	allowed := map[string]bool{}
	for _, key := range strings.Split(provisionedDiskProjection, ",") {
		allowed[key] = true
	}
	for key, value := range fields {
		if !allowed[key] || bytes.Equal(value, []byte("null")) {
			return nil, errInvalidJSON
		}
	}
	target := HostDiskTarget{Project: r.Project, Zone: r.Zone}
	if !w.matches(target, id, "disks", "READY") || w.SizeGb != body.SizeGb || !computeSelfLinkMatches(w.Type, body.Type) || !maps.Equal(w.Labels, body.Labels) || len(w.Users) != 0 || w.SourceSnapshot != "" || w.SourceDisk != "" || len(w.DiskEncryptionKey) != 0 || len(w.ResourcePolicies) != 0 {
		return nil, errInvalidJSON
	}
	if r.ExpectedImage == nil {
		if w.SourceImage != "" || w.SourceImageID != "" {
			return nil, errInvalidJSON
		}
	} else if !computeSelfLinkMatches(w.SourceImage, r.ExpectedImage.Source) || w.SourceImageID != r.ExpectedImage.ID {
		return nil, errInvalidJSON
	}
	return json.Marshal(w)
}

// ObserveProvisionedDisk rereads the numeric disk twice before attachment. It
// never follows a name after replacement or mutates an existing resource.
func (c *ReadClient) ObserveProvisionedDisk(ctx context.Context, account string, r provision.DiskCreationRequest, id ComputeIdentity) (ProvisionedDiskObservation, error) {
	fail := func() (ProvisionedDiskObservation, error) {
		return ProvisionedDiskObservation{}, &ReadError{kind: ReadFailureIdentity, source: "provisioned disk readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	r.Body = bytes.Clone(r.Body)
	r.CreationPermissions = append([]provision.PermissionTarget(nil), r.CreationPermissions...)
	if r.ExpectedImage != nil {
		image := *r.ExpectedImage
		r.ExpectedImage = &image
	}
	started := c.clock().UTC()
	binding, body, err := provisionedDiskInputs(account, r, id, started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: r.Project, zone: r.Zone})
	if err != nil {
		return fail()
	}
	var prior []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.run(ctx, "provisioned disk readback", hostDiskArguments(common, "disks", id.ID, provisionedDiskProjection))
		if err != nil {
			return fail()
		}
		data, err := matchProvisionedDisk(raw, r, id, body)
		if err != nil || pass > 0 && !bytes.Equal(data, prior) {
			return fail()
		}
		prior = data
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema, Binding        string
		Disk                   json.RawMessage
		ObservedAt, ValidUntil time.Time
	}{"ProvisionedDiskObservationV1", binding, prior, started, until})
	if err != nil {
		return fail()
	}
	return ProvisionedDiskObservation{data, binding, started, until}, nil
}
