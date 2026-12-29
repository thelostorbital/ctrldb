// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func preparationArguments(t *testing.T, directory string) []string {
	t.Helper()
	return []string{"test-harness", "prepare-apply", "--plan", "testdata/wf-test-plan.json",
		"--approve-plan", fixtureCompiledPlan(t).DocumentHash(), "--account", fixtureAccount,
		"--project", fixtureProject, "--envelope-out", filepath.Join(directory, "envelope.json")}
}

func confirmationArguments(envelope control.BootstrapEnvelopeV2, directory string) []string {
	return []string{"test-harness", "confirm-apply", "--envelope", filepath.Join(directory, "envelope.json"),
		"--approve-envelope", envelope.EnvelopeSHA256, "--account", fixtureAccount,
		"--project", fixtureProject, "--confirmation-out", filepath.Join(directory, "confirmation.json")}
}

func TestPrepareShowAndConfirmApplyRemainLocalAndImmutable(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	observer := &fakeObserver{t: t}
	providers := Providers{Observer: observer}
	result := runCLI(t, providers, fixedNow, preparationArguments(t, directory)...)
	if result.code != ExitOK || !strings.Contains(result.stdout, LiveApplyRefusal) {
		t.Fatalf("prepare: %+v", result)
	}
	path := filepath.Join(directory, "envelope.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := control.ParseBootstrapEnvelopeV2(before)
	if err != nil {
		t.Fatal(err)
	}
	show := runCLI(t, providers, fixedNow, "test-harness", "show-apply", "--json", path)
	var prepared PreparedPacket
	if show.code != ExitOK || json.Unmarshal([]byte(show.stdout), &prepared) != nil ||
		prepared.Schema != "WFTestPreparedPacketV1" || prepared.OperationID != envelope.OperationID ||
		prepared.Packet.Hashes.EnvelopeHash != envelope.EnvelopeSHA256 || prepared.Packet.ApprovalReady ||
		len(prepared.Packet.Blockers) != 2 || len(prepared.Packet.Resources) != len(envelope.ExpectedObservations) {
		t.Fatalf("show: %+v", show)
	}
	human := runCLI(t, providers, fixedNow, "test-harness", "show-apply", path)
	if human.code != ExitOK || !strings.Contains(human.stdout, envelope.EnvelopeSHA256) ||
		!strings.Contains(human.stdout, "NOT APPROVAL-READY") || strings.Contains(human.stdout, "has not been sealed") {
		t.Fatalf("human show: %+v", human)
	}
	confirmed := runCLI(t, providers, fixedNow.Add(time.Second), confirmationArguments(envelope, directory)...)
	if confirmed.code != ExitOK || !strings.Contains(confirmed.stdout, LiveApplyRefusal) {
		t.Fatalf("confirm: %+v", confirmed)
	}
	confirmationPath := filepath.Join(directory, "confirmation.json")
	encoded, err := os.ReadFile(confirmationPath)
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := control.ParseBootstrapConfirmationV1(encoded)
	if err != nil || control.ValidateBootstrapConfirmationV1(confirmation, envelope, fixedNow.Add(time.Second)) != nil {
		t.Fatalf("saved confirmation: %v", err)
	}
	for _, file := range []string{path, confirmationPath} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private file mode: %s, %v", file, err)
		}
	}
	if again := runCLI(t, providers, fixedNow, preparationArguments(t, directory)...); again.code != ExitError {
		t.Fatalf("envelope overwrite: %+v", again)
	}
	if again := runCLI(t, providers, fixedNow.Add(time.Second), confirmationArguments(envelope, directory)...); again.code != ExitError {
		t.Fatalf("confirmation overwrite: %+v", again)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || observer.calls != 0 {
		t.Fatal("local ceremony changed envelope bytes or observed cloud state")
	}
	afterConfirmation, err := os.ReadFile(confirmationPath)
	if err != nil || !bytes.Equal(encoded, afterConfirmation) {
		t.Fatal("confirmation was overwritten")
	}
	applied := runCLI(t, providers, fixedNow, "test-harness", "apply", "--envelope", path, "--confirmation", confirmationPath)
	if applied.code != ExitPreconditionFailed || !strings.Contains(applied.stderr, LiveApplyRefusal) || observer.calls != 0 {
		t.Fatalf("confirmation bypassed live block: %+v", applied)
	}
}

func TestPreparationRejectsMismatchesWithoutWriting(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, flag, value string }{
		{"hash", "--approve-plan", strings.Repeat("0", 64)},
		{"plan id", "--approve-plan", "plan-0123456789abcdef"},
		{"account", "--account", "other@example.invalid"},
		{"project", "--project", "other-project"},
		{"missing approval", "--approve-plan", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			args := preparationArguments(t, directory)
			for i := range args {
				if args[i] == test.flag {
					args[i+1] = test.value
					break
				}
			}
			result := runCLI(t, Providers{}, fixedNow, args...)
			if result.code == ExitOK || result.stdout != "" {
				t.Fatalf("accepted: %+v", result)
			}
			if _, err := os.Stat(filepath.Join(directory, "envelope.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid request wrote an envelope: %v", err)
			}
		})
	}
}

func TestPreparationAndConfirmationRecheckClockBeforeWrite(t *testing.T) {
	t.Parallel()
	for _, confirm := range []bool{false, true} {
		for _, second := range []time.Time{fixedNow.Add(-time.Second), fixedNow.Add(4 * time.Minute), time.Time{}} {
			directory := t.TempDir()
			args := preparationArguments(t, directory)
			output := filepath.Join(directory, "envelope.json")
			if confirm {
				if result := runCLI(t, Providers{}, fixedNow, args...); result.code != ExitOK {
					t.Fatalf("prepare: %+v", result)
				}
				envelope, err := readPreparedEnvelope(output)
				if err != nil {
					t.Fatal(err)
				}
				args = confirmationArguments(envelope, directory)
				output = filepath.Join(directory, "confirmation.json")
			}
			var stdout, stderr bytes.Buffer
			calls := 0
			code := Run(args, &stdout, &stderr, Environment{
				Getenv:  func(string) string { t.Fatal("environment consulted"); return "" },
				HomeDir: func() (string, error) { t.Fatal("credential directory consulted"); return "", nil },
				Now: func() time.Time {
					calls++
					if calls == 1 {
						return fixedNow
					}
					return second
				},
			}, Providers{})
			if code != ExitStalePlan || stdout.Len() != 0 {
				t.Fatalf("late clock accepted: %d %s", code, stderr.String())
			}
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("late clock failure wrote output: %v", err)
			}
		}
	}
}

func TestPreparedEnvelopeTamperingExpiryAndNonregularInput(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	if result := runCLI(t, Providers{}, fixedNow, preparationArguments(t, directory)...); result.code != ExitOK {
		t.Fatalf("prepare: %+v", result)
	}
	path := filepath.Join(directory, "envelope.json")
	envelope, err := readPreparedEnvelope(path)
	if err != nil {
		t.Fatal(err)
	}
	if result := runCLI(t, Providers{}, envelope.Approval.ValidUntil, confirmationArguments(envelope, directory)...); result.code != ExitApprovalRequired {
		t.Fatalf("expired confirmation: %+v", result)
	}
	expired := runCLI(t, Providers{}, envelope.Approval.ValidUntil, "test-harness", "show-apply", "--json", path)
	if expired.code != ExitOK || !strings.Contains(expired.stdout, "prepared envelope is expired") {
		t.Fatalf("expired review: %+v", expired)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encoded = bytes.Replace(encoded, []byte(envelope.EnvelopeSHA256), []byte(strings.Repeat("0", 64)), 1)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if result := runCLI(t, Providers{}, fixedNow, "test-harness", "show-apply", path); result.code != ExitStalePlan || result.stdout != "" {
		t.Fatalf("tampered show: %+v", result)
	}
	if result := runCLI(t, Providers{}, fixedNow, confirmationArguments(envelope, directory)...); result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatalf("tampered confirmation: %+v", result)
	}
	if _, err := readLocalArtifact(directory, 10); err == nil {
		t.Fatal("directory accepted")
	}
	if _, err := readLocalArtifact(path, 10); err == nil {
		t.Fatal("oversized artifact accepted")
	}
	if _, err := os.Stat(filepath.Join(directory, "confirmation.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid confirmation wrote output")
	}
}
