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
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// A local proposal fixture does not authenticate host observations.
func rotationCLIFixture() hostoperation.ApplicationRotationReview {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	hash := strings.Repeat("1", 64)
	user := func(name, id, state string) hostmongo.ApplicationUserState {
		return hostmongo.ApplicationUserState{User: name, AuthDB: "admin", UserID: strings.Repeat(id, 32), OperationID: "op-bbbbbbbbbbbbbbbb", State: state, DocumentSHA256: hash, ObservedAt: now}
	}
	a, b := user("app-a", "a", "active"), user("app-b", "b", "authorizationLocked")
	r := hostoperation.ApplicationRotationReview{
		Schema: "ApplicationRotationReviewV1", Account: "owner@example.invalid", Environment: "fixture-env", OperationID: "op-aaaaaaaaaaaaaaaa", ApplyOperationID: "op-bbbbbbbbbbbbbbbb", ApplyCompletionSHA256: hash, EnrollmentSHA256: hash,
		Profile: "app", ActiveUser: "app-a", StandbyUser: "app-b", Secret: "projects/fixture-project/secrets/ctrldb-fixture-env-app-app", SecretMetadataSHA256: hash, ProtectionSHA256: hash, CreatedAt: now, ValidUntil: now.Add(20 * time.Minute),
		Observation: hostoperation.ApplicationUsersObservation{Schema: "HostApplicationUsersV1", AuthorizationSHA256: hash, ConfigurationSHA256: hash, OriginalReceiptSHA256: hash, ObservedAt: now, ValidUntil: now.Add(30 * time.Second),
			Resources: hostoperation.BootResourceIdentity{Project: "fixture-project", ProjectNumber: "123456789", Zone: "us-central1-a", InstanceName: "fixture-vm", InstanceID: "123", ServiceAccount: "fixture-host@fixture-project.iam.gserviceaccount.com", BootDisk: hostoperation.BootDiskIdentity{Name: "fixture-boot", ID: "456", DeviceName: "boot"}, DataDisk: hostoperation.BootDiskIdentity{Name: "fixture-data", ID: "789", DeviceName: "data"}},
			Pairs:     []hostoperation.ApplicationPairObservation{{Profile: "app", OriginalA: a, OriginalB: b, A: a, B: b}}},
	}

	r.Schema = "ApplicationRotationReviewV2"
	r.ValidUntil = now.Add(2 * time.Hour)
	r.Lifecycle = &hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 1800, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 300, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}}
	return r
}

func rotationCLIArgs(t *testing.T, r hostoperation.ApplicationRotationReview) ([]string, string, string) {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, out := filepath.Join(dir, "review.json"), filepath.Join(dir, "approval.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"user", "rotate", "approve", "--review", path, "--logical", r.Profile, "--account", r.Account, "--project", r.Observation.Resources.Project, "--confirm-review", growthArtifactHash(raw), "--confirm-environment", r.Environment, "--confirm-operation", r.OperationID, "--confirm-retirement", r.Lifecycle.RetirementMode, "--accept-manual-restart", "--accept-admin-certificate", "--approval-out", out}
	if r.Lifecycle.AllowIdle {
		args = append(args, "--accept-idle")
	}
	return args, path, out
}

func TestApplicationRotationLocalConsent(t *testing.T) {
	for _, immediate := range []bool{false, true} {
		r := rotationCLIFixture()
		if immediate {
			r.Lifecycle.RetirementMode = "lock-now"
			r.Lifecycle.GraceHours = 0
			r.Lifecycle.AllowIdle = true
		}
		args, path, out := rotationCLIArgs(t, r)
		var stdout, stderr bytes.Buffer
		env := Environment{Context: context.Background(), Now: func() time.Time { return r.CreatedAt }, Getenv: func(string) string { t.Fatal("local consent queried environment"); return "" }, HomeDir: func() (string, error) { t.Fatal("local consent queried home"); return "", nil }}
		if code := Run(args, &stdout, &stderr, env, Providers{}); code != ExitOK {
			t.Fatalf("%d: %s", code, stderr.String())
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		a, err := control.ParseDeploymentApproval(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := a.ReviewedApplicationRotation()
		if err != nil || got.Lifecycle.AllowIdle != immediate || got.Profile != r.Profile {
			t.Fatal("consent binding", err)
		}
		info, err := os.Stat(out)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("private output", err)
		}
		if !strings.Contains(stdout.String(), "Live rotation orchestration is unavailable") {
			t.Fatal(stdout.String())
		}
		repeat := runCLI(t, Providers{}, r.CreatedAt, args...)
		after, _ := os.ReadFile(out)
		if repeat.code != ExitError || !bytes.Equal(raw, after) {
			t.Fatal("existing consent overwritten", repeat)
		}
		for _, at := range []time.Time{r.CreatedAt.Add(-time.Second), r.CreatedAt, r.ValidUntil} {
			result := runCLI(t, Providers{}, at, "user", "rotate", "show", "--review", path, "--json")
			var display applicationRotationDisplay
			if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &display) != nil || display.Schema != "ApplicationRotationReviewDisplayV1" || display.ExecutionAdmission != "not-established" || display.LiveExecutionAvailable {
				t.Fatal(result)
			}
			want := "current"
			if at.Before(r.CreatedAt) {
				want = "not-yet-valid"
			} else if !at.Before(r.ValidUntil) {
				want = "expired"
			}
			if display.Validity != want {
				t.Fatal(display.Validity, want)
			}
			if display.CertificateAccessLevel != "os-admin-login" || display.CertificateUseSeconds != 300 {
				t.Fatal("temporary administrator access missing from display")
			}
		}
	}
}

func TestApplicationRotationConsentRejectsMismatch(t *testing.T) {
	for _, flag := range []string{"--logical", "--account", "--project", "--confirm-review", "--confirm-environment", "--confirm-operation", "--confirm-retirement", "--accept-manual-restart", "--accept-admin-certificate", "--accept-idle", "--review", "--approval-out"} {
		t.Run(flag, func(t *testing.T) {
			r := rotationCLIFixture()
			args, _, out := rotationCLIArgs(t, r)
			if flag == "--accept-idle" {
				args = append(args, flag)
			} else {
				for i, a := range args {
					if a == flag {
						if flag == "--accept-manual-restart" || flag == "--accept-admin-certificate" {
							args[i] += "=false"
						} else {
							args[i+1] = "mismatch"
						}
						break
					}
				}
			}
			result := runCLI(t, Providers{}, r.CreatedAt, args...)
			if result.code == ExitOK || result.stdout != "" {
				t.Fatal(result)
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("consent created", err)
			}
		})
	}
}

func TestApplicationRotationReviewRejectsMalformedAndUnsafeProfiles(t *testing.T) {
	for _, fault := range []string{"v1", "unknown", "duplicate", "trailing", "profile", "profile-control"} {
		t.Run(fault, func(t *testing.T) {
			r := rotationCLIFixture()
			args, path, out := rotationCLIArgs(t, r)
			raw, _ := os.ReadFile(path)
			switch fault {
			case "v1":
				r.Schema = "ApplicationRotationReviewV1"
				r.Lifecycle = nil
				r.ValidUntil = r.CreatedAt.Add(20 * time.Minute)
				raw, _ = json.Marshal(r)
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"ApplicationRotationReviewV2",`), raw[1:]...)
			case "trailing":
				raw = append(raw, ' ')
			default:
				profile := "bad_name"
				if fault == "profile-control" {
					profile = "bad\nname"
				}
				// Keep dependent names and canonical JSON consistent to isolate profile validation.
				r.Profile = profile
				r.ActiveUser, r.StandbyUser = profile+"-a", profile+"-b"
				r.Secret = "projects/fixture-project/secrets/ctrldb-fixture-env-app-" + profile
				pair := &r.Observation.Pairs[0]
				pair.Profile = profile
				pair.A.User, pair.OriginalA.User = r.ActiveUser, r.ActiveUser
				pair.B.User, pair.OriginalB.User = r.StandbyUser, r.StandbyUser
				raw, _ = json.Marshal(r)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			for _, command := range [][]string{args, {"user", "rotate", "show", "--review", path, "--json"}} {
				result := runCLI(t, Providers{}, r.CreatedAt, command...)
				if result.code == ExitOK || result.stdout != "" {
					t.Fatal(result)
				}
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("malformed consent created")
			}
		})
	}
}

func TestApplicationRotationConsentClockAndCancellation(t *testing.T) {
	for _, fault := range []string{"expired", "future", "rollback", "expires-before-write", "expires-after-write", "canceled", "cancels-before-write", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			r := rotationCLIFixture()
			args, _, out := rotationCLIArgs(t, r)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "symlink" {
				if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), out); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			env := Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return "", nil }, Now: func() time.Time {
				calls++
				switch fault {
				case "expired":
					return r.ValidUntil
				case "future":
					return r.CreatedAt.Add(-time.Second)
				case "rollback":
					if calls >= 2 {
						return r.CreatedAt.Add(-time.Second)
					}
				case "expires-before-write":
					if calls >= 2 {
						return r.ValidUntil
					}
				case "expires-after-write":
					if calls >= 3 {
						return r.ValidUntil
					}
				case "cancels-before-write":
					if calls >= 2 {
						cancel()
					}
				}
				return r.CreatedAt
			}}
			var stdout, stderr bytes.Buffer
			code := Run(args, &stdout, &stderr, env, Providers{})
			if code == ExitOK || stdout.Len() != 0 {
				t.Fatal(code, stdout.String())
			}
			info, err := os.Lstat(out)
			if fault == "expires-after-write" {
				if err != nil || !info.Mode().IsRegular() || !strings.Contains(stderr.String(), "preserve") {
					t.Fatal("partial consent not retained", err)
				}
			} else if fault == "symlink" {
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("symlink replaced")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("unsafe consent written", err)
			}
		})
	}
}
