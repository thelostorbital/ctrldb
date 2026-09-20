// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
)

type BootImageRequest = bootreview.ImageRequest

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

type bootImageWire = bootreview.Image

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
	if bootreview.ValidateImage(w, r, now) != nil {
		return w, errInvalidJSON
	}
	var features []map[string]json.RawMessage
	if json.Unmarshal(fields["guestOsFeatures"], &features) != nil || len(features) == 0 || len(features) > 32 {
		return w, errInvalidJSON
	}
	for _, f := range features {
		if len(f) != 1 || f["type"] == nil {
			return w, errInvalidJSON
		}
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
	document, err := json.Marshal(bootImageDocument{Schema: "BootImagePinV1", ImageProject: r.ImageProject, Image: encoded, ObservedAt: started, ValidUntil: until})
	if err != nil {
		return fail()
	}
	return BootImagePin{r, original, started, until, document}, nil
}

// InspectBootImageDocument validates saved review data only. It does not return
// a live pin or establish that provider reads ever occurred.
func InspectBootImageDocument(document []byte, r BootImageRequest, at time.Time) (time.Time, error) {
	until, err := bootreview.InspectImage(document, r, at)
	if err != nil {
		return time.Time{}, errInvalidJSON
	}
	return until, nil
}

type bootImageDocument = bootreview.ImageDocument
