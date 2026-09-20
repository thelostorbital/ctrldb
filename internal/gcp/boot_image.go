// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"
)

type BootImageRequest struct {
	Account, Project, ImageProject, Family string
	BootDiskGiB                            int64
}

// BootImagePin identifies a freshly observed image incarnation. This does not
// attest a tested kernel/runtime, permission to create disks, or creation custody.
// Disk readback must independently match SourceImageID after insertion.
type BootImagePin struct {
	request                BootImageRequest
	image                  bootImageWire
	observedAt, validUntil time.Time
	document               []byte
}

func (p BootImagePin) JSON() []byte          { return bytes.Clone(p.document) }
func (p BootImagePin) ID() string            { return p.image.ID }
func (p BootImagePin) Name() string          { return p.image.Name }
func (p BootImagePin) ValidUntil() time.Time { return p.validUntil }
func (p BootImagePin) FreshFor(r BootImageRequest, now time.Time) bool {
	return len(p.document) > 0 && r == p.request && !now.Before(p.observedAt) && now.Before(p.validUntil)
}

type bootImageWire struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	SelfLink          string          `json:"selfLink"`
	Family            string          `json:"family"`
	CreationTimestamp time.Time       `json:"creationTimestamp"`
	Status            string          `json:"status"`
	Architecture      string          `json:"architecture"`
	DiskSizeGb        string          `json:"diskSizeGb"`
	Deprecated        json.RawMessage `json:"deprecated,omitempty"`
	GuestOsFeatures   []struct {
		Type string `json:"type"`
	} `json:"guestOsFeatures"`
}

const bootImageProjection = "--format=json(id,name,selfLink,family,creationTimestamp,status,architecture,diskSizeGb,deprecated,guestOsFeatures)"

func parseBootImage(raw []byte, r BootImageRequest, now time.Time) (bootImageWire, error) {
	var w bootImageWire
	if decodeNetworkProviderJSON(raw, &w) != nil {
		return w, errInvalidJSON
	}
	// Exact field spellings, independent of provider whitespace or key order.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return w, errInvalidJSON
	}
	for k := range fields {
		switch k {
		case "id", "name", "selfLink", "family", "creationTimestamp", "status", "architecture", "diskSizeGb", "deprecated", "guestOsFeatures":
		default:
			return w, errInvalidJSON
		}
	}
	size, err := strconv.ParseInt(w.DiskSizeGb, 10, 64)
	if err != nil || strconv.FormatInt(size, 10) != w.DiskSizeGb || size <= 0 || size > r.BootDiskGiB || !validNetworkID(w.ID) || !networkNamePattern.MatchString(w.Name) || w.Family != r.Family || w.Status != "READY" || w.Architecture != "X86_64" || w.CreationTimestamp.IsZero() || w.CreationTimestamp.After(now) || len(w.Deprecated) != 0 || !computeSelfLinkMatches(w.SelfLink, "projects/"+r.ImageProject+"/global/images/"+w.Name) {
		return w, errInvalidJSON
	}
	var features []map[string]json.RawMessage
	if json.Unmarshal(fields["guestOsFeatures"], &features) != nil || len(features) == 0 || len(features) > 32 {
		return w, errInvalidJSON
	}
	seen := map[string]bool{}
	for i, f := range features {
		if len(f) != 1 || f["type"] == nil || w.GuestOsFeatures[i].Type == "" || seen[w.GuestOsFeatures[i].Type] {
			return w, errInvalidJSON
		}
		seen[w.GuestOsFeatures[i].Type] = true
	}
	if !seen["UEFI_COMPATIBLE"] {
		return w, errInvalidJSON
	}
	return w, nil
}

// ObserveBootImage resolves the family then rereads the exact numeric image ID
// and the family. Any replacement, deprecation or family advance rejects the
// observation. It never creates infrastructure or changes gcloud configuration.
func (c *ReadClient) ObserveBootImage(ctx context.Context, r BootImageRequest) (BootImagePin, error) {
	fail := func() (BootImagePin, error) {
		return BootImagePin{}, &ReadError{kind: ReadFailureIdentity, source: "boot image pin"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !accountPattern.MatchString(r.Account) || !iamProjectIDPattern.MatchString(r.Project) || !iamProjectIDPattern.MatchString(r.ImageProject) || !networkNamePattern.MatchString(r.Family) || r.BootDiskGiB <= 0 {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: r.Account, project: r.Project})
	if err != nil {
		return BootImagePin{}, err
	}
	common.project = r.ImageProject
	var original bootImageWire
	var encoded []byte
	for pass := 0; pass < 3; pass++ {
		verb, id := "describe-from-family", r.Family
		if pass == 1 {
			verb, id = "describe", original.ID
		}
		raw, err := c.run(ctx, "boot image incarnation", append(globalArguments(common, "compute", "images", verb, id), bootImageProjection))
		if err != nil {
			return BootImagePin{}, err
		}
		observed, err := parseBootImage(raw, r, started)
		if err != nil {
			return fail()
		}
		data, err := json.Marshal(observed)
		if err != nil || pass > 0 && !bytes.Equal(data, encoded) {
			return fail()
		}
		original, encoded = observed, data
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return fail()
	}
	document, err := json.Marshal(bootImageDocument{"BootImagePinV1", r.ImageProject, encoded, started, until})
	if err != nil {
		return fail()
	}
	return BootImagePin{r, original, started, until, document}, nil
}

// InspectBootImageDocument validates saved review data only. It does not return
// a live pin or establish that provider reads ever occurred.
func InspectBootImageDocument(document []byte, r BootImageRequest, at time.Time) (time.Time, error) {
	var d bootImageDocument
	if len(document) == 0 || len(document) > 16384 || json.Unmarshal(document, &d) != nil {
		return time.Time{}, errInvalidJSON
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, document) || d.Schema != "BootImagePinV1" || d.ImageProject != r.ImageProject || d.ObservedAt.IsZero() || d.ObservedAt.Location() != time.UTC || d.ValidUntil.Location() != time.UTC || !d.ValidUntil.After(d.ObservedAt) || d.ValidUntil.Sub(d.ObservedAt) > 5*time.Minute || at.Before(d.ObservedAt) || !at.Before(d.ValidUntil) {
		return time.Time{}, errInvalidJSON
	}
	image, err := parseBootImage(d.Image, r, d.ObservedAt)
	if err != nil {
		return time.Time{}, err
	}
	raw, err := json.Marshal(image)
	if err != nil || !bytes.Equal(raw, d.Image) {
		return time.Time{}, errInvalidJSON
	}
	return d.ValidUntil, nil
}

type bootImageDocument struct {
	Schema       string          `json:"schema"`
	ImageProject string          `json:"imageProject"`
	Image        json.RawMessage `json:"image"`
	ObservedAt   time.Time       `json:"observedAt"`
	ValidUntil   time.Time       `json:"validUntil"`
}
