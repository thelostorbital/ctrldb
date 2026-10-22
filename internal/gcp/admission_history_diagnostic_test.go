// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Rehash terminal references as well: rejection must follow from contradictory
// admission history, not merely a mismatched session digest.
func contradictSuccessfulAdmission(t *testing.T, dir control.StateDirectory, op string) {
	t.Helper()
	name := "deployment-host-session-" + op + ".outcome.json"
	var session applicationHistorySession
	applicationHistoryRead(t, dir, name, &session)
	session.Progress.AdmissionFailure = "provider-revalidation"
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
	t.Run("deployment", func(t *testing.T) {
		dir, approval, now := growthSourceFixture(t)
		op := approval.Scope().OperationID
		if _, err := readDiskGrowthSource(dir, op, now); err != nil {
			t.Fatal(err)
		}
		contradictSuccessfulAdmission(t, dir, op)
		if _, err := readDiskGrowthSource(dir, op, now); err == nil {
			t.Fatal("contradictory deployment accepted")
		}
	})
	t.Run("application", func(t *testing.T) {
		dir, op, now, _ := applicationHistoryFixture(t)
		if _, err := ReadApplicationHistory(dir, op, now); err != nil {
			t.Fatal(err)
		}
		contradictSuccessfulAdmission(t, dir, op)
		if _, err := ReadApplicationHistory(dir, op, now); err == nil {
			t.Fatal("contradictory application history accepted")
		}
	})
	t.Run("restore", func(t *testing.T) {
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
		session.Session.AdmissionFailure = "ownership-observation"
		applicationHistoryWrite(t, source.directory, name, session)
		if _, err := readDiskGrowthRecovery(source, op, now); err == nil {
			t.Fatal("contradictory restore history accepted")
		}
	})
}
