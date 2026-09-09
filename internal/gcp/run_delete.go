// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	schemaInstanceDelete = "gcloud-560/compute-instances-delete-v1"
	schemaDiskDelete     = "gcloud-560/compute-disks-delete-v1"
	schemaFirewallDelete = "gcloud-560/compute-firewall-rules-delete-v1"
	deleteFormat         = "json(name)"
)

// WipeDeleter is the only delete surface in this package. It executes solely
// sealed cleanup deletions produced by the cleanup selector, pinned to the
// client's explicit project, and never accepts a plain resource name.
type WipeDeleter struct {
	client *RunClient
}

var _ cleanup.Deleter = (*WipeDeleter)(nil)

// WipeDeleter returns the delete adapter bound to this client's identity.
func (client *RunClient) WipeDeleter() *WipeDeleter {
	return &WipeDeleter{client: client}
}

// Delete issues exactly one foreground delete for one sealed deletion.
func (deleter *WipeDeleter) Delete(ctx context.Context, deletion cleanup.Deletion) error {
	if deleter == nil || deleter.client == nil {
		return runError(RunFailureInvalid, "delete adapter")
	}
	if !deletion.Sealed() {
		return runError(RunFailureUnsealed, "deletion")
	}
	identity := deletion.Identity
	if identity.Project != deleter.client.project {
		return runError(RunFailureCrossProject, "deletion")
	}
	if identity.Service != isolation.ComputeServiceName || !runJobNamePattern.MatchString(identity.Name) {
		return runError(RunFailureUnsupported, "deletion")
	}
	source, arguments, err := deleteArguments(deletion)
	if err != nil {
		return err
	}
	_, err = deleter.client.run(ctx, source, deleter.client.arguments(deleteFormat, arguments...))
	if err != nil {
		return err
	}
	return nil
}

func deleteArguments(deletion cleanup.Deletion) (string, []string, error) {
	identity := deletion.Identity
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		if identity.Kind != isolation.ComputeInstanceKind || identity.Scope != isolation.ResourceScopeZone || !runZonePattern.MatchString(identity.Location) || !deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaInstanceDelete)
		}
		return schemaInstanceDelete, []string{"compute", "instances", "delete", identity.Name, "--zone=" + identity.Location, "--keep-disks=all"}, nil
	case isolation.CleanupComputeDisks:
		if identity.Kind != isolation.ComputeDiskKind || deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
		}
		switch identity.Scope {
		case isolation.ResourceScopeZone:
			if !runZonePattern.MatchString(identity.Location) {
				return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
			}
			return schemaDiskDelete, []string{"compute", "disks", "delete", identity.Name, "--zone=" + identity.Location}, nil
		case isolation.ResourceScopeRegion:
			if !runRegionPattern.MatchString(identity.Location) {
				return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
			}
			return schemaDiskDelete, []string{"compute", "disks", "delete", identity.Name, "--region=" + identity.Location}, nil
		}
		return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
	case isolation.CleanupComputeFirewalls:
		if identity.Kind != isolation.ComputeFirewallKind || identity.Scope != isolation.ResourceScopeGlobal || identity.Location != "global" || deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaFirewallDelete)
		}
		return schemaFirewallDelete, []string{"compute", "firewall-rules", "delete", identity.Name}, nil
	default:
		return "", nil, runError(RunFailureUnsupported, "deletion")
	}
}
