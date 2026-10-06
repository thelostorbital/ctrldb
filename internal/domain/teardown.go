// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package domain

// TeardownWorkflowID identifies evidence-based deletion of a completed
// disposable deployment. It is admitted only for the disposable environment
// class and never selects the permanent control or audit buckets.
const TeardownWorkflowID = "WF-TEARDOWN-01"

// DeploymentWorkflowID reports whether id names an operation that may hold a
// deployment environment lock. The set is closed; unknown ids fail closed.
func DeploymentWorkflowID(id string) bool {
	return id == ProvisioningWorkflowID || id == TeardownWorkflowID
}
