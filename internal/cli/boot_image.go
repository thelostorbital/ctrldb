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
	FreshFor(gcp.BootImageRequest, time.Time) bool
}
type BootImageObserver interface {
	ObserveBootImage(context.Context, gcp.BootImageRequest) (BootImageEvidence, error)
}
type bootImageReader struct{ client *gcp.ReadClient }

func (r bootImageReader) ObserveBootImage(ctx context.Context, request gcp.BootImageRequest) (BootImageEvidence, error) {
	return r.client.ObserveBootImage(ctx, request)
}
