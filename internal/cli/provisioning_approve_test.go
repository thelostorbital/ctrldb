// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func provisioningApprovalArguments(t *testing.T) ([]string, string, provision.Plan) {
	t.Helper()
	directory := t.TempDir()
	input := filepath.Join(directory, "plan.json")
	output := filepath.Join(directory, "approval.json")
	providers := Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}
	result := runCLI(t, providers, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", input)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := provision.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	return []string{"provision", "approve", "--plan", input, "--approve-plan", review.DocumentSHA256, "--account", fixtureAccount, "--project", review.Project, "--approval-out", output}, output, plan
}

func TestProvisioningApprovalWritesExactOfflineConsent(t *testing.T) {
	args, path, plan := provisioningApprovalArguments(t)
	var stdout, stderr bytes.Buffer
	// No default environment, credentials, provider executable or home lookup.
	env := Environment{Context: context.Background(), Now: func() time.Time { return fixedNow }, Getenv: func(string) string { t.Fatal("environment consulted"); return "" }, HomeDir: func() (string, error) { t.Fatal("home consulted"); return "", nil }}
	code := Run(append(args, "--json"), &stdout, &stderr, env, Providers{})
	if code != ExitOK {
		t.Fatal(code, stderr.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil || !approval.ValidAt(fixedNow) || !bytes.Equal(approval.PlanJSON(), plan.JSON()) {
		t.Fatal("wrong consent", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("output permissions", err)
	}
	var result struct {
		Schema, OperationID, PlanSHA256, ApprovalSHA256, ProposedPolicySHA256, ExecutionAdmission string
		LiveApplyEnabled                                                                          bool
		ValidUntil                                                                                time.Time
	}
	if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Schema != "DeploymentConsentSummaryV1" || result.OperationID != approval.Scope().OperationID || result.PlanSHA256 != approval.Scope().PlanSHA256 || result.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || result.ExecutionAdmission != "not-established" || result.LiveApplyEnabled || !result.ValidUntil.Equal(approval.ValidUntil()) {
		t.Fatal("incorrect summary", stdout.String())
	}
	review, err := plan.Review(fixedNow)
	if err != nil || result.ProposedPolicySHA256 != review.PolicySHA256 {
		t.Fatal("policy binding", err)
	}
	again := runCLI(t, Providers{}, fixedNow, args...)
	after, readErr := os.ReadFile(path)
	if again.code != ExitError || readErr != nil || !bytes.Equal(after, raw) {
		t.Fatal("existing consent overwritten", again, readErr)
	}
	other := append([]string(nil), args...)
	other[len(other)-1] = path + ".second"
	second := runCLI(t, Providers{}, fixedNow, other...)
	if second.code != ExitOK || !strings.Contains(second.stdout, "Deployment execution remains unavailable") {
		t.Fatal(second)
	}
	secondRaw, err := os.ReadFile(path + ".second")
	if err != nil {
		t.Fatal(err)
	}
	otherApproval, err := control.ParseDeploymentApproval(secondRaw)
	if err != nil || otherApproval.Scope().OperationID == approval.Scope().OperationID {
		t.Fatal("operation identity reused", err)
	}
}

func TestProvisioningApprovalRejectsInvalidConsentWithoutOutput(t *testing.T) {
	for _, fault := range []string{"account", "project", "hash", "plan-id", "missing", "extra", "corrupt", "expired", "stale-evidence", "zero-clock", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			args, path, _ := provisioningApprovalArguments(t)
			at := fixedNow
			expected := ExitApprovalRequired
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "account":
				args[7] = "other@example.invalid"
			case "project":
				args[9] = "other-project"
			case "hash":
				args[5] = strings.Repeat("f", 64)
			case "plan-id":
				args[5] = "plan-1111111111111111"
			case "missing":
				args[5] = ""
				expected = ExitUsage
			case "extra":
				args = append(args, "extra")
				expected = ExitUsage
			case "corrupt":
				if err := os.WriteFile(args[3], []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				expected = ExitPreconditionFailed
			case "expired":
				at = at.Add(time.Hour)
			case "stale-evidence":
				at = at.Add(time.Minute)
			case "zero-clock":
				at = time.Time{}
				expected = ExitPreconditionFailed
			case "canceled":
				cancel()
				expected = ExitPreconditionFailed
			}
			var out, errOut bytes.Buffer
			code := Run(args, &out, &errOut, Environment{Getenv: func(string) string { t.Fatal("environment consulted"); return "" }, HomeDir: func() (string, error) { t.Fatal("home consulted"); return "", nil }, Context: ctx, Now: func() time.Time { return at }}, Providers{})
			if code != expected || out.Len() != 0 {
				t.Fatal("invalid consent accepted", code, errOut.String())
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid consent created output", err)
			}
		})
	}
}

func TestProvisioningApprovalRechecksClockAndCancellationAtWrite(t *testing.T) {
	for _, fault := range []string{"rollback", "rollback-subsecond", "expired-before", "evidence-expired-before", "canceled-before", "expired-after", "canceled-after"} {
		t.Run(fault, func(t *testing.T) {
			args, path, _ := provisioningApprovalArguments(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			env := Environment{Getenv: func(string) string { t.Fatal("environment consulted"); return "" }, HomeDir: func() (string, error) { t.Fatal("home consulted"); return "", nil }, Context: ctx, Now: func() time.Time {
				calls++
				if fault == "rollback-subsecond" {
					if calls == 1 {
						return fixedNow.Add(500 * time.Millisecond)
					}
					return fixedNow.Add(400 * time.Millisecond)
				}
				if calls == 2 {
					switch fault {
					case "rollback":
						return fixedNow.Add(-time.Second)
					case "expired-before":
						return fixedNow.Add(time.Hour)
					case "evidence-expired-before":
						return fixedNow.Add(time.Minute)
					case "canceled-before":
						cancel()
					}
				}
				if calls == 3 {
					switch fault {
					case "expired-after":
						return fixedNow.Add(time.Hour)
					case "canceled-after":
						cancel()
					}
				}
				return fixedNow
			}}
			var out, errOut bytes.Buffer
			code := Run(args, &out, &errOut, env, Providers{})
			if code != ExitStalePlan || out.Len() != 0 {
				t.Fatal("late failure reported success", code, errOut.String())
			}
			raw, err := os.ReadFile(path)
			if strings.HasSuffix(fault, "-after") {
				if err != nil {
					t.Fatal("written evidence removed", err)
				}
				if _, err := control.ParseDeploymentApproval(raw); err != nil {
					t.Fatal("written consent corrupt", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("pre-write refusal created file", err)
			}
		})
	}
}
