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

func rotationInspectionCLIArgs(t *testing.T) ([]string, time.Time, string) {
	t.Helper()
	args, now, out := vmCLIApproveArgs(t, true)
	raw, err := os.ReadFile(args[3])
	if err != nil {
		t.Fatal(err)
	}
	r, err := provision.ParseHostInspectionReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Purpose = provision.HostInspectionApplicationRotationPurpose
	raw, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args[3], raw, 0600); err != nil {
		t.Fatal(err)
	}
	for i, arg := range args {
		if arg == "--confirm-review" {
			args[i+1] = growthArtifactHash(raw)
		}
	}
	return append([]string{"user", "rotate", "inspection-approve"}, args[2:]...), now, out
}

func TestApplicationRotationInspectionLocalConsentAndPurposeIsolation(t *testing.T) {
	for _, fault := range []string{"none", "account", "project", "confirm-review", "confirm-environment", "confirm-operation", "accept-admin-certificate", "expired", "existing", "vm-purpose", "rotation-to-vm"} {
		t.Run(fault, func(t *testing.T) {
			args, now, out := rotationInspectionCLIArgs(t)
			switch fault {
			case "vm-purpose":
				vm, at, path := vmCLIApproveArgs(t, true)
				args = append([]string{"user", "rotate", "inspection-approve"}, vm[2:]...)
				now, out = at, path
			case "rotation-to-vm":
				args = append([]string{"provision", "vm-inspection-approve"}, args[3:]...)
			case "expired":
				now = now.Add(time.Hour)
			case "existing":
				if err := os.WriteFile(out, []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				for i, arg := range args {
					if arg == "--"+fault {
						if fault == "accept-admin-certificate" {
							args[i] += "=false"
						} else {
							args[i+1] = "wrong"
						}
					}
				}
			}
			got := runCLI(t, Providers{}, now, args...)
			if fault == "none" {
				if got.code != ExitOK {
					t.Fatal(got)
				}
				raw, err := os.ReadFile(out)
				if err != nil {
					t.Fatal(err)
				}
				a, err := control.ParseDeploymentApproval(raw)
				if err != nil {
					t.Fatal(err)
				}
				r, err := a.ReviewedHostInspection()
				if err != nil || r.Purpose != provision.HostInspectionApplicationRotationPurpose {
					t.Fatal(err)
				}
				if _, err := a.ReviewedApplicationRotation(); err == nil {
					t.Fatal("inspection consent authorized rotation")
				}
				info, _ := os.Stat(out)
				if info.Mode().Perm() != 0600 {
					t.Fatal("public consent")
				}
				return
			}
			if got.code == ExitOK || got.stdout != "" {
				t.Fatal(got)
			}
			if fault == "existing" {
				raw, _ := os.ReadFile(out)
				if string(raw) != "sentinel" {
					t.Fatal("existing output overwritten")
				}
			} else if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("rejected consent written")
			}
		})
	}
}

func TestApplicationRotationPolicyInputExplicitAndUnambiguous(t *testing.T) {
	policy := applicationRotationPolicyInput{Schema: "ApplicationRotationPolicyInputV1", ReviewValiditySeconds: 7200, Lifecycle: *rotationCLIFixture().Lifecycle}
	raw, _ := json.MarshalIndent(policy, "", "  ")
	if _, err := parseApplicationRotationPolicy(raw); err != nil {
		t.Fatal("formatted policy", err)
	}
	for _, fault := range []string{"unknown", "duplicate", "missing-idle", "short", "overflow", "url", "mode"} {
		p := policy
		p.Lifecycle.HealthChecks = append(p.Lifecycle.HealthChecks[:0:0], p.Lifecycle.HealthChecks...)
		switch fault {
		case "short":
			p.ReviewValiditySeconds = 1
		case "overflow":
			p.ReviewValiditySeconds = 1 << 62
		case "url":
			p.Lifecycle.HealthChecks[0].URL = "http://app.example.invalid"
		case "mode":
			p.Lifecycle.RestartMode = "command"
		}
		body, _ := json.Marshal(p)
		switch fault {
		case "unknown":
			body = append([]byte(`{"extra":true,`), body[1:]...)
		case "duplicate":
			body = bytes.Replace(body, []byte(`"allowIdle":false`), []byte(`"allowIdle":false,"allowIdle":false`), 1)
		case "missing-idle":
			body = bytes.Replace(body, []byte(`"allowIdle":false,`), nil, 1)
		}
		if _, err := parseApplicationRotationPolicy(body); err == nil {
			t.Fatal("bad policy", fault)
		}
	}
}

func TestApplicationRotationPreparationRefusesBeforeProvider(t *testing.T) {
	old := liveApply
	defer func() { liveApply = old }()
	liveApply = ""
	if got := runCLI(t, Providers{}, fixedNow, "user", "rotate", "review-prepare"); got.code != ExitApprovalRequired || !strings.Contains(got.stderr, LiveApplyRefusal) {
		t.Fatal(got)
	}
	liveApply = "enabled"
	for _, fault := range []string{"scope", "expired", "vm-purpose", "existing", "missing-policy"} {
		t.Run(fault, func(t *testing.T) {
			approve, now, approvalPath := rotationInspectionCLIArgs(t)
			if fault == "vm-purpose" {
				approve, now, approvalPath = vmCLIApproveArgs(t, true)
			}
			if got := runCLI(t, Providers{}, now, approve...); got.code != ExitOK {
				t.Fatal(got)
			}
			out := filepath.Join(t.TempDir(), "review.json")
			args := []string{"user", "rotate", "review-prepare", "--inspection-approval", approvalPath, "--state-dir", "/missing-state", "--operation", "op-ffffffffffffffff", "--logical", "app", "--policy", "/missing-policy", "--account", "operator@example.invalid", "--project", "example-project", "--gcloud", "/missing-gcloud", "--output", out}
			if fault == "scope" {
				for i, arg := range args {
					if arg == "--project" {
						args[i+1] = "foreign-project"
					}
				}
			}
			if fault == "expired" {
				now = now.Add(time.Hour)
			}
			if fault == "existing" {
				if err := os.WriteFile(out+".evidence.json", []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got := runCLI(t, Providers{}, now, args...)
			if got.code == ExitOK || got.stdout != "" || strings.Contains(got.stderr, "gcloud") {
				t.Fatal("reached provider", got)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("failed review created")
			}
		})
	}
}

func TestApplicationRotationReviewBundlePreservesPartialAndExisting(t *testing.T) {
	r := rotationCLIFixture()
	raw, _ := json.Marshal(r)
	evidence, _ := json.Marshal(struct {
		Schema       string    `json:"schema"`
		ReviewSHA256 string    `json:"reviewSHA256"`
		ObservedAt   time.Time `json:"observedAt"`
		ValidUntil   time.Time `json:"validUntil"`
	}{"OriginalApplicationRotationPreviewEvidenceV1", growthArtifactHash(raw), r.CreatedAt, r.CreatedAt.Add(20 * time.Second)})
	for _, fault := range []string{"none", "existing", "bad-evidence", "expired", "rollback", "partial", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "review.json")
			data := evidence
			if fault == "existing" {
				if err := os.WriteFile(output+".evidence.json", []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "bad-evidence" {
				data = []byte(`{}`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			calls := 0
			run := invocation{environment: Environment{Context: ctx, Now: func() time.Time {
				calls++
				if fault == "expired" || fault == "partial" && calls == 2 {
					return r.ValidUntil
				}
				if fault == "rollback" {
					return r.CreatedAt.Add(-time.Second)
				}
				return r.CreatedAt
			}}}
			_, err := run.writeRotationReview(output, raw, data, r.CreatedAt)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{output, output + ".evidence.json"} {
					info, e := os.Stat(path)
					if e != nil || info.Mode().Perm() != 0600 {
						t.Fatal("private bundle", e)
					}
				}
				return
			}
			if err == nil {
				t.Fatal("unsafe bundle written")
			}
			if _, e := os.Stat(output); !os.IsNotExist(e) {
				t.Fatal("review preceded evidence")
			}
			if fault == "partial" {
				saved, e := os.ReadFile(output + ".evidence.json")
				if e != nil || !bytes.Equal(saved, evidence) {
					t.Fatal("partial evidence lost")
				}
			}
			if fault == "existing" {
				saved, _ := os.ReadFile(output + ".evidence.json")
				if string(saved) != "sentinel" {
					t.Fatal("existing evidence overwritten")
				}
			}
		})
	}
}
