// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"time"
)

// PublicBootSource identifies the supported public image and destination image
// policy together. It is not an IAM test result, operator approval, permission
// to create disks, or creation custody. Custom images cannot use this path.
// https://docs.cloud.google.com/compute/docs/images/os-details
// https://docs.cloud.google.com/compute/docs/images/restricting-image-access
// Public images are available by default, subject to trusted-image restrictions;
// custom-image IAM and unreadable publisher IAM policies are separate concerns.
type PublicBootSource struct {
	pin                    BootImagePin
	policy                 TrustedImagePolicy
	observedAt, validUntil time.Time
	document               []byte
}

func (p PublicBootSource) JSON() []byte      { return bytes.Clone(p.document) }
func (p PublicBootSource) Pin() BootImagePin { return p.pin }
func (p PublicBootSource) FreshFor(r BootImageRequest, now time.Time) bool {
	return len(p.document) > 0 && !now.Before(p.observedAt) && now.Before(p.validUntil) && p.pin.FreshFor(r, now) && p.policy.FreshFor(r.Account, r.Project, r.ImageProject, now)
}

// ObservePublicBootSource combines real observations; it accepts neither saved
// receipts nor caller-asserted public status. The final numeric image read must
// still match the pin observed before policy discovery. Any failure discards
// the whole result, without trying a weaker image-access method.
func (c *ReadClient) ObservePublicBootSource(ctx context.Context, r BootImageRequest) (PublicBootSource, error) {
	fail := func() (PublicBootSource, error) {
		return PublicBootSource{}, &ReadError{kind: ReadFailureIdentity, source: "public boot source"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || r.ImageProject != "ubuntu-os-cloud" || r.Family != "ubuntu-2204-lts" {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	pin, err := c.ObserveBootImage(ctx, r)
	if err != nil {
		return PublicBootSource{}, err
	}
	policy, err := c.ObserveTrustedImagePolicy(ctx, r.Account, r.Project, r.ImageProject)
	if err != nil {
		return PublicBootSource{}, err
	}
	now := c.clock().UTC()
	if now.Before(started) || !pin.FreshFor(r, now) || !policy.FreshFor(r.Account, r.Project, r.ImageProject, now) {
		return fail()
	}
	raw, err := c.readPublicBootImage(ctx, r, pin.ID())
	if err != nil {
		return PublicBootSource{}, err
	}
	image, err := parseBootImage(raw, r, started)
	if err != nil {
		return fail()
	}
	before, e1 := json.Marshal(pin.image)
	after, e2 := json.Marshal(image)
	if e1 != nil || e2 != nil || !bytes.Equal(before, after) {
		return fail()
	}
	if pin.validUntil.Before(until) {
		until = pin.validUntil
	}
	if policy.validUntil.Before(until) {
		until = policy.validUntil
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || !finished.Before(until) {
		return fail()
	}
	document, err := json.Marshal(bootreview.PublicBootSourceDocument{Schema: "PublicBootSourceV1", Account: r.Account, Project: r.Project, ImageProject: r.ImageProject, Family: r.Family, Image: pin.JSON(), EffectivePolicy: policy.JSON(), ObservedAt: started, ValidUntil: until})
	if err != nil {
		return fail()
	}
	return PublicBootSource{pin, policy, started, until, document}, nil
}

// Revalidate the original image after policy discovery. This observation must
// not reuse the numeric read made while resolving the earlier family pin.
func (c *ReadClient) readPublicBootImage(ctx context.Context, request BootImageRequest, id string) ([]byte, error) {
	ctx = withFreshReads(ctx)
	if c.googleIdentity == nil {
		return c.run(ctx, "public boot source identity", append(globalArguments(commandContext{account: request.Account, project: request.ImageProject}, "compute", "images", "describe", id), bootImageProjection))
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: request.Account, project: request.Project})
	if err != nil {
		return nil, err
	}
	return c.readBootImage(ctx, common, request.ImageProject, id, googleBootImageNumeric)
}
