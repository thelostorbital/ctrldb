// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"time"
)

// MaintenanceResumeCommandSigningBytes separates post-restart commands from
// preparation commands, including the otherwise shared refresh and finish kinds.
func MaintenanceResumeCommandSigningBytes(command []byte) []byte {
	return append([]byte("CtrlDB Host VM Maintenance Resume Command V1\n"), command...)
}

// VerifyMaintenanceResumeCommand authenticates bytes only. The live protocol
// must additionally enforce challenge, sequence, stage and retained authority.
// Its sequence budget accommodates 64 health probes and 64 request refreshes.
func VerifyMaintenanceResumeCommand(raw []byte, key ed25519.PublicKey, now time.Time) (MaintenanceCommand, string, error) {
	return verifyMaintenanceCommand(raw, key, now, true)
}

func validMaintenanceResumePayload(command MaintenanceCommand) bool {
	switch command.Kind {
	case "resume-begin", "resume-engine", "resume-services", "resume-health",
		"resume-recovered-health", "resume-complete-boot", "resume-complete", "finish":
		return command.Payload == nil
	case "refresh":
		return len(command.Payload) > 0 && len(command.Payload) <= MaxMaintenanceEnvelopeBytes
	case "resume-pitr", "resume-completion-health":
		return len(command.Payload) > 0 && len(command.Payload) <= 16384
	default:
		return false
	}
}

// MaintenanceResumeCommandAllowed describes wire ordering only. Pending health
// probes remain at stage 5; only a successful health receipt advances it.
// Refresh ends before completion health so final proofs remain request-bound.
func MaintenanceResumeCommandAllowed(stage int, kind string) bool {
	if kind == "refresh" {
		return stage > 0 && stage <= 6
	}
	stages := [...]string{"resume-begin", "resume-engine", "resume-services", "resume-health",
		"resume-pitr", "resume-recovered-health", "resume-completion-health",
		"resume-complete-boot", "resume-complete", "finish"}
	return stage >= 0 && stage < len(stages) && kind == stages[stage]
}
