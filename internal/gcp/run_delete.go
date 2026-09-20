// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

// WipeDeleter is the runtime's closed deletion boundary. The pinned provider
// adapter requires authoritative creation evidence for each selected incarnation.
// Label-based wipe selection does not provide that evidence, so this build
// refuses every generic wipe deletion before invoking a process.
type WipeDeleter struct {
	client *RunClient
}

var _ cleanup.Deleter = (*WipeDeleter)(nil)

func (client *RunClient) WipeDeleter() *WipeDeleter {
	return &WipeDeleter{client: client}
}

// Delete deliberately exposes no name-only fallback or enable flag. A fresh
// read cannot prevent replacement between observation and deletion. Enabling
// cleanup requires a separately implemented provider-enforced precondition or
// exclusivity protocol; sealed selection alone is insufficient.
func (deleter *WipeDeleter) Delete(ctx context.Context, deletion cleanup.Deletion) error {
	if ctx == nil || deleter == nil || deleter.client == nil {
		return runError(RunFailureInvalid, "delete adapter")
	}
	if !deletion.Sealed() {
		return runError(RunFailureUnsealed, "deletion")
	}
	if deletion.Identity.Project != deleter.client.project {
		return runError(RunFailureCrossProject, "deletion")
	}
	return runError(RunFailureUnsupported, "automatic deletion blocked: authoritative creation evidence unavailable")
}
