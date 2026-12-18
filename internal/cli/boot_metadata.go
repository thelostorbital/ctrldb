// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
)

// BootMetadataEvidence is a transient planning prerequisite. Its JSON receipt
// records review scope and expiry; execution must observe both scopes again.
type BootMetadataEvidence interface {
	JSON() []byte
	FreshFor(account, project, zone string, now time.Time) bool
}
type BootMetadataObserver interface {
	ObserveBootMetadata(context.Context, string, string, string) (BootMetadataEvidence, error)
}
type bootMetadataReader struct{ client *gcp.ReadClient }

func (r bootMetadataReader) ObserveBootMetadata(ctx context.Context, account, project, zone string) (BootMetadataEvidence, error) {
	return r.client.ObserveBootMetadata(ctx, account, project, zone)
}

func (run *invocation) observeBootMetadata(ctx context.Context, executable, account, project, zone string) (BootMetadataEvidence, error) {
	reader := run.providers.BootMetadata
	if reader == nil {
		client, err := run.readClient(executable)
		if err != nil {
			return nil, err
		}
		reader = bootMetadataReader{client}
	}
	return reader.ObserveBootMetadata(ctx, account, project, zone)
}
