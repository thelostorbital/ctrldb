// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"time"
)

type BootImageEvidence interface {
	JSON() []byte
	SourceJSON() []byte
	FreshFor(gcp.BootImageRequest, time.Time) bool
}
type BootImageObserver interface {
	ObserveBootImage(context.Context, gcp.BootImageRequest) (BootImageEvidence, error)
}
type bootImageReader struct{ client *gcp.ReadClient }

func (r bootImageReader) ObserveBootImage(ctx context.Context, request gcp.BootImageRequest) (BootImageEvidence, error) {
	source, err := r.client.ObservePublicBootSource(ctx, request)
	if err != nil {
		return nil, err
	}
	return publicBootImageReview{source}, nil
}

// Preserve the combined freshness bound while retaining the separately pinned
// image document used to render the disk body. Both documents enter the plan.
type publicBootImageReview struct{ source gcp.PublicBootSource }

func (p publicBootImageReview) JSON() []byte       { return p.source.Pin().JSON() }
func (p publicBootImageReview) SourceJSON() []byte { return p.source.JSON() }
func (p publicBootImageReview) FreshFor(r gcp.BootImageRequest, at time.Time) bool {
	return p.source.FreshFor(r, at)
}
