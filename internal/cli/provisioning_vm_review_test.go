// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func vmCLIApproveArgs(t *testing.T, inspection bool) ([]string, time.Time, string) {
	t.Helper()
	files, review := vmCLIReviewFixture(t)
	dir := t.TempDir()
	command := "vm-approve"
	raw := files.review
	if inspection {
		command = "vm-inspection-approve"
		r := provision.HostInspectionReview{Schema: "HostInspectionReviewV1", AccessLevel: "os-admin-login", Purpose: "vm-maintenance-preview", Account: review.Account, Project: review.Project, ProjectNumber: review.ProjectNumber, Environment: review.Environment, OperationID: review.OperationID, ApplyOperationID: review.ApplyOperationID, ApplyApprovalSHA256: review.ApplyApprovalSHA256, ApplyApprovedAt: review.ApplyApprovedAt, ApplyPlan: review.ApplyPlan, SourceSHA256: strings.Repeat("a", 64), EnrollmentSHA256: review.EnrollmentSHA256, SessionKeySHA256: strings.Repeat("b", 64), Zone: review.Zone, Instance: review.Instance, ServiceAccount: "ctrldb-host@example-project.iam.gserviceaccount.com", CredentialLifetimeSeconds: 300, CertificateIssuanceAcknowledged: true, CreatedAt: review.CreatedAt, ValidUntil: review.ValidUntil}
		var err error
		raw, err = json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provision.ParseHostInspectionReview(raw); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{filepath.Join(dir, "review.json"), filepath.Join(dir, "running.json"), filepath.Join(dir, "retained.json")}
	for i, data := range [][]byte{raw, files.running, files.retained} {
		if err := os.WriteFile(paths[i], data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(dir, "approval.json")
	args := []string{"provision", command, "--review", paths[0], "--account", review.Account, "--project", review.Project, "--confirm-review", growthArtifactHash(raw), "--confirm-environment", review.Environment, "--confirm-operation", review.OperationID, "--approval-out", output}
	if inspection {
		args = append(args, "--accept-admin-certificate")
	} else {
		args = append(args, "--running-forecast", paths[1], "--retained-forecast", paths[2], "--confirm-action", review.Action, "--accept-admin-certificate", "--accept-downtime", "--accept-pitr-gap", "--accept-recurring-charge", "--accept-manual-recovery")
	}
	return args, review.CreatedAt, output
}

func TestVMApprovalsBindExplicitLocalConsent(t *testing.T) {
	for _, inspection := range []bool{false, true} {
		mode := "maintenance"
		if inspection {
			mode = "inspection"
		}
		faults := []string{"none", "account", "project", "confirm-review", "confirm-environment", "confirm-operation", "expired", "existing output", "unknown field"}
		if inspection {
			faults = append(faults, "accept-admin-certificate")
		} else {
			faults = append(faults, "running-forecast", "retained-forecast", "confirm-action", "accept-admin-certificate", "accept-downtime", "accept-pitr-gap", "accept-recurring-charge", "accept-manual-recovery")
		}
		for _, fault := range faults {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				args, now, output := vmCLIApproveArgs(t, inspection)
				expected := ExitApprovalRequired
				switch fault {
				case "none":
					expected = ExitOK
				case "expired":
					now = now.Add(time.Hour)
				case "existing output":
					expected = ExitError
					if err := os.WriteFile(output, []byte("sentinel"), 0600); err != nil {
						t.Fatal(err)
					}
				case "unknown field":
					raw, err := os.ReadFile(args[3])
					if err != nil {
						t.Fatal(err)
					}
					raw = append([]byte(`{"unknown":true,`), raw[1:]...)
					if err := os.WriteFile(args[3], raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				for i, arg := range args {
					if arg != "--"+fault {
						continue
					}
					if strings.HasPrefix(fault, "accept-") {
						args[i] += "=false"
						expected = ExitUsage
						if fault == "accept-pitr-gap" {
							expected = ExitApprovalRequired
						}
					} else if strings.HasSuffix(fault, "-forecast") {
						if err := os.WriteFile(args[i+1], []byte(`{}`), 0600); err != nil {
							t.Fatal(err)
						}
					} else {
						args[i+1] = "wrong"
					}
				}
				got := runCLI(t, Providers{}, now, args...)
				if got.code != expected {
					t.Fatalf("got %+v; expected %d", got, expected)
				}
				if fault == "none" {
					raw, err := os.ReadFile(output)
					if err != nil {
						t.Fatal(err)
					}
					a, err := control.ParseDeploymentApproval(raw)
					if err != nil || !a.ValidAt(now) || !strings.Contains(got.stdout, "Execution admission is not established") {
						t.Fatal("invalid consent", err)
					}
					if inspection {
						if _, err := a.ReviewedHostInspection(); err != nil {
							t.Fatal(err)
						}
						if _, err := a.ReviewedVMMaintenance(); err == nil {
							t.Fatal("inspection granted VM authority")
						}
					} else if _, err := a.ReviewedVMMaintenance(); err != nil {
						t.Fatal(err)
					}
				} else if fault == "existing output" {
					raw, err := os.ReadFile(output)
					if err != nil || string(raw) != "sentinel" {
						t.Fatal("overwrote consent")
					}
				} else if _, err := os.Lstat(output); !os.IsNotExist(err) {
					t.Fatal("failed consent produced output")
				}
			})
		}
	}
}

func TestVMReviewPreparationRequiresLiveBuildBeforeInputs(t *testing.T) {
	old := liveApply
	liveApply = ""
	defer func() { liveApply = old }()
	got := runCLI(t, Providers{}, fixedNow, "provision", "vm-review-prepare")
	if got.code != ExitApprovalRequired || !strings.Contains(got.stderr, LiveApplyRefusal) {
		t.Fatalf("%+v", got)
	}
	liveApply = "enabled"
	got = runCLI(t, Providers{}, fixedNow, "provision", "vm-review-prepare")
	if got.code != ExitUsage {
		t.Fatalf("%+v", got)
	}
}

func TestVMReviewPreparationRefusesBeforeProviderAccess(t *testing.T) {
	old := liveApply
	liveApply = "enabled"
	defer func() { liveApply = old }()
	for _, fault := range []string{"account", "project", "expired", "wrong workflow", "existing sidecar", "missing workload"} {
		t.Run(fault, func(t *testing.T) {
			approve, now, approvalPath := vmCLIApproveArgs(t, fault != "wrong workflow")
			if got := runCLI(t, Providers{}, now, approve...); got.code != ExitOK {
				t.Fatal(got)
			}
			output := filepath.Join(t.TempDir(), "vm.json")
			args := []string{"provision", "vm-review-prepare", "--inspection-approval", approvalPath,
				"--state-dir", "/missing-original-state", "--recovery-operation", "op-0000000000000003",
				"--operation", "op-0000000000000004", "--action", "restart", "--workload", "/missing-workload",
				"--account", "operator@example.invalid", "--project", "example-project",
				"--gcloud", "/missing-reviewed-gcloud", "--output", output}
			want := ExitApprovalRequired
			switch fault {
			case "account", "project":
				for i, arg := range args {
					if arg == "--"+fault {
						args[i+1] = "wrong"
					}
				}
			case "expired":
				now, want = now.Add(time.Hour), ExitStalePlan
			case "existing sidecar":
				want = ExitPreconditionFailed
				if err := os.WriteFile(output+".running.json", []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing workload":
				want = ExitPreconditionFailed
			}
			got := runCLI(t, Providers{}, now, args...)
			if got.code != want || got.stdout != "" || strings.Contains(got.stderr, "gcloud") {
				t.Fatalf("got %+v; expected %d before provider", got, want)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("rejected preparation created a review")
			}
			if fault == "existing sidecar" {
				raw, err := os.ReadFile(output + ".running.json")
				if err != nil || string(raw) != "sentinel" {
					t.Fatal("existing sidecar changed")
				}
			}
		})
	}
}

func vmCLIReviewFixture(t *testing.T) (vmReviewFiles, provision.VMMaintenanceReview) {
	t.Helper()
	raw, err := os.ReadFile("../control/testdata/vm-maintenance-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseVMMaintenanceReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	running, retained := []byte(`{"synthetic":"running"}`), []byte(`{"synthetic":"retained"}`)
	review.Cost.RunningForecastSHA256, review.Cost.RetainedForecastSHA256 = growthArtifactHash(running), growthArtifactHash(retained)
	raw, err = json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal(struct {
		Schema, ReviewSHA256   string
		ObservedAt, ValidUntil time.Time
	}{"OriginalVMMaintenancePreviewEvidenceV1", growthArtifactHash(raw), review.CreatedAt, review.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	return vmReviewFiles{raw, running, retained, evidence}, review
}

func TestVMReviewBundleCreateOnlyAndPreservesPartialArtifacts(t *testing.T) {
	files, review := vmCLIReviewFixture(t)
	for _, fault := range []string{"none", "existing sidecar", "bad running", "bad evidence", "expired", "clock reversal", "partial expiry"} {
		t.Run(fault, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "growth.json")
			f := files
			if fault == "bad running" {
				f.running = []byte(`{}`)
			}
			if fault == "bad evidence" {
				f.evidence = []byte(`{}`)
			}
			if fault == "existing sidecar" {
				if err := os.WriteFile(output+".running.json", []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			run := invocation{environment: Environment{Context: context.Background(), Now: func() time.Time {
				calls++
				if fault == "expired" || fault == "partial expiry" && calls == 3 {
					return review.ValidUntil
				}
				if fault == "clock reversal" {
					return review.CreatedAt.Add(-time.Nanosecond)
				}
				return review.CreatedAt
			}}}
			_, err := run.writeVMReview(output, f, review.CreatedAt)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				for i, path := range vmReviewOutputPaths(output) {
					raw, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					want := [][]byte{files.running, files.retained, files.evidence, files.review}[i]
					info, e := os.Stat(path)
					if e != nil || info.Mode().Perm() != 0600 || !bytes.Equal(raw, want) {
						t.Fatal("wrong artifact or permissions")
					}
				}
				if _, err := run.writeVMReview(output, f, review.CreatedAt); err == nil {
					t.Fatal("overwrite allowed")
				}
				return
			}
			if err == nil {
				t.Fatal("bad bundle accepted")
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("review written before all sidecars verified")
			}
			if fault == "partial expiry" {
				for _, path := range vmReviewOutputPaths(output)[:2] {
					if _, err := os.Stat(path); err != nil {
						t.Fatal("partial evidence removed", err)
					}
				}
			}
			if fault == "existing sidecar" {
				raw, err := os.ReadFile(output + ".running.json")
				if err != nil || string(raw) != "sentinel" {
					t.Fatal("existing artifact changed")
				}
			}
		})
	}
}
