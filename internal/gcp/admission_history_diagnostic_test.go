// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Rehash terminal references as well: rejection must follow from contradictory
// admission history, not merely a mismatched session digest.
func contradictSuccessfulAdmission(t *testing.T, dir control.StateDirectory, op, diagnostic string) {
	t.Helper()
	name := "deployment-host-session-" + op + ".outcome.json"
	var session applicationHistorySession
	applicationHistoryRead(t, dir, name, &session)
	switch diagnostic {
	case "admission":
		session.Progress.AdmissionFailure = "provider-revalidation"
	case "ownership":
		session.Progress.OwnershipFailure = "refresh-issue"
	case "observation":
		session.Progress.ObservationFailure = "ownership-expiry"
	case "provider":
		session.Progress.ProviderAdmissionFailure = "renewal-revalidation"
	case "protection":
		session.Progress.ProtectionObservationFailure = "storage-access"
	default:
		t.Fatal("unknown diagnostic fixture")
	}
	applicationHistoryWrite(t, dir, name, session)
	digest := backupHash(growthSourceJSON(t, session))
	prefix := "deployment-storage-admission-" + op
	var intent applicationHistoryTerminal
	applicationHistoryRead(t, dir, prefix+".deployment-terminal-intent.json", &intent)
	intent.SessionSHA256 = digest
	applicationHistoryWrite(t, dir, prefix+".deployment-terminal-intent.json", intent)
	var completion DeploymentCompletion
	applicationHistoryRead(t, dir, prefix+".deployment-terminal-result.json", &completion)
	completion.SessionSHA256 = digest
	applicationHistoryWrite(t, dir, prefix+".deployment-terminal-result.json", completion)
}

func TestHistoricalSuccessRejectsAdmissionFailureDiagnostic(t *testing.T) {
	for _, diagnostic := range []string{"admission", "ownership", "observation", "provider", "protection"} {
		t.Run(diagnostic, func(t *testing.T) {
			t.Run("deployment", func(t *testing.T) {
				dir, approval, now := growthSourceFixture(t)
				op := approval.Scope().OperationID
				if _, err := readDiskGrowthSource(dir, op, now); err != nil {
					t.Fatal(err)
				}
				contradictSuccessfulAdmission(t, dir, op, diagnostic)
				if _, err := readDiskGrowthSource(dir, op, now); err == nil {
					t.Fatal("contradictory deployment accepted")
				}
			})
			t.Run("application", func(t *testing.T) {
				dir, op, now, _ := applicationHistoryFixture(t)
				if _, err := ReadApplicationHistory(dir, op, now); err != nil {
					t.Fatal(err)
				}
				contradictSuccessfulAdmission(t, dir, op, diagnostic)
				if _, err := ReadApplicationHistory(dir, op, now); err == nil {
					t.Fatal("contradictory application history accepted")
				}
			})
		})
	}
	for _, diagnostic := range []string{"admission", "ownership", "observation"} {
		t.Run("restore/"+diagnostic, func(t *testing.T) {
			source, op, now := growthRecoveryFixture(t)
			if _, err := readDiskGrowthRecovery(source, op, now); err != nil {
				t.Fatal(err)
			}
			name := "restore-host-session-" + op + ".outcome.json"
			var session struct {
				Schema   string
				Session  control.RestoreHostSessionResult
				Verified map[string][]byte
			}
			applicationHistoryRead(t, source.directory, name, &session)
			switch diagnostic {
			case "admission":
				session.Session.AdmissionFailure = "ownership-observation"
			case "ownership":
				session.Session.OwnershipFailure = "refresh-issue"
			case "observation":
				session.Session.ObservationFailure = "ownership-expiry"
			}
			applicationHistoryWrite(t, source.directory, name, session)
			if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
				t.Fatal("contradictory restore history accepted")
			}
		})
	}
}
