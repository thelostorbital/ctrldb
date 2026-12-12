// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package domain

// TeardownWorkflowID identifies evidence-based deletion of a completed
// disposable deployment. It is admitted only for the disposable environment
// class and never selects the permanent control or audit buckets.
const TeardownWorkflowID = "WF-TEARDOWN-01"

// FailedApplyCloseWorkflowID identifies the reviewed closure of a failed
// disposable apply: releasing its expired, held lock and recording what it
// created. It never holds the lock and never deletes a resource.
const FailedApplyCloseWorkflowID = "WF-CLOSE-FAILED-01"

// RestoreWorkflowID identifies an isolated restore rehearsal of a completed
// deployment. It creates, verifies and deletes only its own temporary target
// and copy; it never writes the source deployment or its backups.
const RestoreWorkflowID = "WF-RESTORE-01"

// DiskGrowthWorkflowID identifies irreversible expansion of an existing data
// disk and its XFS filesystem under a separate, current approval.
const DiskGrowthWorkflowID = "WF-DISK-GROWTH-01"

// VMMaintenanceWorkflowID identifies one database-aware stop, start or restart
// of an existing VM under a separate approval and continuous ownership.
const VMMaintenanceWorkflowID = "WF-VM-MAINTENANCE-01"

// HostInspectionWorkflowID identifies explicitly approved temporary credential
// issuance and read-only inspection of an existing deployment.
const HostInspectionWorkflowID = "WF-HOST-INSPECTION-01"

// ApplicationRotationWorkflowID identifies separately approved alternating
// application credentials under the same exclusive deployment lock.
const ApplicationRotationWorkflowID = "WF-MDB-07"

// DeploymentWorkflowID reports whether id names an operation that may hold a
// deployment environment lock. The set is closed; unknown ids fail closed.
func DeploymentWorkflowID(id string) bool {
	return id == ProvisioningWorkflowID || id == TeardownWorkflowID || id == RestoreWorkflowID || id == DiskGrowthWorkflowID || id == VMMaintenanceWorkflowID || id == HostInspectionWorkflowID || id == ApplicationRotationWorkflowID
}
