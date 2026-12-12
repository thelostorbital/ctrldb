// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthCLIReviewFixture(t *testing.T) (growthReviewFiles, provision.DiskGrowthReview) {
	t.Helper()
	raw, err := os.ReadFile("../control/testdata/disk-growth-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	current, increment := []byte(`{"synthetic":"current"}`), []byte(`{"synthetic":"increment"}`)
	review.Cost.CurrentForecastSHA256, review.Cost.IncrementForecastSHA256 = growthArtifactHash(current), growthArtifactHash(increment)
	raw, err = json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal(struct{ Schema, ReviewSHA256 string }{"DiskGrowthReviewEvidenceV1", growthArtifactHash(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return growthReviewFiles{raw, current, increment, evidence}, review
}

func TestGrowthReviewBundleCreateOnlyAndPreservesPartialArtifacts(t *testing.T) {
	files, review := growthCLIReviewFixture(t)
	for _, fault := range []string{"none", "existing sidecar", "bad current", "bad evidence", "expired", "clock reversal", "partial expiry"} {
		t.Run(fault, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "growth.json")
			f := files
			if fault == "bad current" {
				f.current = []byte(`{}`)
			}
			if fault == "bad evidence" {
				f.evidence = []byte(`{}`)
			}
			if fault == "existing sidecar" {
				if err := os.WriteFile(output+".current.json", []byte("sentinel"), 0600); err != nil {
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
			_, err := run.writeGrowthReview(output, f, review.CreatedAt)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				for i, path := range growthOutputPaths(output) {
					raw, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					want := [][]byte{files.current, files.increment, files.evidence, files.review}[i]
					info, e := os.Stat(path)
					if e != nil || info.Mode().Perm() != 0600 || !bytes.Equal(raw, want) {
						t.Fatal("wrong artifact or permissions")
					}
				}
				if _, err := run.writeGrowthReview(output, f, review.CreatedAt); err == nil {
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
				for _, path := range growthOutputPaths(output)[:2] {
					if _, err := os.Stat(path); err != nil {
						t.Fatal("partial evidence removed", err)
					}
				}
			}
			if fault == "existing sidecar" {
				raw, err := os.ReadFile(output + ".current.json")
				if err != nil || string(raw) != "sentinel" {
					t.Fatal("existing artifact changed")
				}
			}
		})
	}
}

func growthCLIApproveArgs(t *testing.T) ([]string, provision.DiskGrowthReview, string) {
	t.Helper()
	files, review := growthCLIReviewFixture(t)
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "review.json"), filepath.Join(dir, "current.json"), filepath.Join(dir, "increment.json")}
	for i, raw := range [][]byte{files.review, files.current, files.increment} {
		if err := os.WriteFile(paths[i], raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(dir, "approval.json")
	return []string{"provision", "grow-approve", "--review", paths[0], "--current-forecast", paths[1], "--increment-forecast", paths[2], "--account", review.Account, "--project", review.Project, "--confirm-review", growthArtifactHash(files.review), "--confirm-environment", review.Environment, "--confirm-operation", review.OperationID, "--accept-irreversible", "--accept-recurring-charge", "--approval-out", output}, review, output
}
func TestGrowthApproveBindsExactForecastsAndConsequencesLocally(t *testing.T) {
	for _, fault := range []string{"none", "account", "project", "confirm-review", "confirm-environment", "confirm-operation", "current-forecast", "increment-forecast", "expired", "existing output"} {
		t.Run(fault, func(t *testing.T) {
			args, review, output := growthCLIApproveArgs(t)
			now := review.CreatedAt
			expected := ExitApprovalRequired
			if fault == "none" {
				expected = ExitOK
			}
			if fault == "expired" {
				now = review.ValidUntil
			}
			if fault == "existing output" {
				expected = ExitError
				if err := os.WriteFile(output, []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for i, arg := range args {
				if arg == "--"+fault {
					if fault == "current-forecast" || fault == "increment-forecast" {
						if err := os.WriteFile(args[i+1], []byte(`{}`), 0600); err != nil {
							t.Fatal(err)
						}
					} else {
						args[i+1] = "wrong"
					}
				}
			}
			result := runCLI(t, Providers{}, now, args...)
			if result.code != expected {
				t.Fatalf("%s: %+v", fault, result)
			}
			if fault == "none" {
				raw, err := os.ReadFile(output)
				if err != nil {
					t.Fatal(err)
				}
				approval, err := control.ParseDeploymentApproval(raw)
				if err != nil {
					t.Fatal(err)
				}
				got, err := approval.ReviewedDiskGrowth()
				if err != nil || got.Cost != review.Cost || got.OperationID != review.OperationID || !strings.Contains(result.stdout, "Execution admission is not established") {
					t.Fatal("consent lost scope", err)
				}
			} else if fault == "existing output" {
				raw, err := os.ReadFile(output)
				if err != nil || string(raw) != "sentinel" {
					t.Fatal("overwrote consent")
				}
			} else if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("failed consent produced file")
			}
		})
	}
	args, review, _ := growthCLIApproveArgs(t)
	for i := 2; i < len(args); {
		width := 2
		if args[i] == "--accept-irreversible" || args[i] == "--accept-recurring-charge" {
			width = 1
		}
		missing := append(append([]string(nil), args[:i]...), args[i+width:]...)
		if result := runCLI(t, Providers{}, review.CreatedAt, missing...); result.code != ExitUsage {
			t.Fatalf("missing %s: %+v", args[i], result)
		}
		i += width
	}
}
func TestGrowthReviewCLIRequiresExplicitPathsAndScope(t *testing.T) {
	full := []string{"provision", "grow-review", "--state-dir", "/state", "--apply-operation", "op-0000000000000001", "--recovery-operation", "op-0000000000000002", "--account", "operator@example.invalid", "--project", "example-project", "--new-size-gib", "200", "--workload", "/workload.json", "--gcloud", "/gcloud", "--output", "/review.json"}
	for i := 2; i < len(full); i += 2 {
		missing := append(append([]string(nil), full[:i]...), full[i+2:]...)
		result := runCLI(t, Providers{}, fixedNow, missing...)
		if result.code != ExitUsage || result.stdout != "" {
			t.Fatalf("missing %s: %+v", full[i], result)
		}
	}
	for _, flag := range []string{"--workload", "--gcloud", "--output"} {
		args := append([]string(nil), full...)
		for i, arg := range args {
			if arg == flag {
				args[i+1] = "relative"
			}
		}
		if result := runCLI(t, Providers{}, fixedNow, args...); result.code != ExitUsage {
			t.Fatalf("relative %s: %+v", flag, result)
		}
	}
}
