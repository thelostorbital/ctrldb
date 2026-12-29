// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

// MaintenanceResumeBegun is authenticated receipt data, not native authority.
// Both boot IDs are retained so the controller can reject a same-boot claim.
type MaintenanceResumeBegun struct {
	Schema              string `json:"schema"`
	OperationID         string `json:"operationId"`
	BootID              string `json:"bootId"`
	StoppedBootID       string `json:"stoppedBootId"`
	AuthorizationSHA256 string `json:"authorizationSHA256"`
	RequestSHA256       string `json:"requestSHA256"`
	StopSealSHA256      string `json:"stopSealSHA256"`
	IntentSHA256        string `json:"intentSHA256"`
}

// MaintenanceEngineResumed exposes receipt fields only. It cannot retain,
// reconstruct or exercise a systemd or host capability.
type MaintenanceEngineResumed = maintenanceEngineResumed

// MaintenanceResumeHealth contains observations only. Recovery object bytes
// and controller reachability still require independent verification.
type MaintenanceResumeHealth = maintenanceResumeHealth

// MaintenanceResumeRecovery is signed controller evidence. Only the retained
// native session can validate it and exercise PITR maintenance authority.
type MaintenanceResumeRecovery = maintenanceResumeRecovery

// MaintenanceRecoveredHealth reports indexed coverage, not verified bytes.
type MaintenanceRecoveredHealth = maintenanceRecoveredHealth

// MaintenanceResumeHealthProbe distinguishes pending coverage from a receipt.
type MaintenanceResumeHealthProbe = maintenanceResumeHealthProbe

type MaintenanceResumeCompletionRecovery = maintenanceResumeCompletionRecovery
type MaintenanceResumeCompletionHealth = maintenanceResumeCompletionHealth
type MaintenanceResumeCompleted = maintenanceResumeCompleted
