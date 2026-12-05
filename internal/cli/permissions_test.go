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
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type permissionProofFunc func(context.Context, PermissionRequest) (bootstrap.PermissionEvidence, error)

func (f permissionProofFunc) Prove(ctx context.Context, request PermissionRequest) (bootstrap.PermissionEvidence, error) {
	return f(ctx, request)
}

func TestPermissionsRejectsUntrustedProofWithoutOutput(t *testing.T) {
	cases := map[string]func(*bootstrap.PermissionEvidence){
		"wrong account": func(e *bootstrap.PermissionEvidence) { e.Account = "other@example.invalid" },
		"wrong project": func(e *bootstrap.PermissionEvidence) { e.Project = "other-project" },
		"missing":       func(e *bootstrap.PermissionEvidence) { e.Grants = e.Grants[1:] },
		"duplicate":     func(e *bootstrap.PermissionEvidence) { e.Grants[1] = e.Grants[0] },
		"denied":        func(e *bootstrap.PermissionEvidence) { e.Grants[0].Granted = false },
		"expired":       func(e *bootstrap.PermissionEvidence) { e.ValidUntil = fixedNow },
		"future":        func(e *bootstrap.PermissionEvidence) { e.ObservedAt = fixedNow.Add(time.Minute) },
		"overlong":      func(e *bootstrap.PermissionEvidence) { e.ValidUntil = fixedNow.Add(time.Hour) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			provider := permissionProofFunc(func(ctx context.Context, r PermissionRequest) (bootstrap.PermissionEvidence, error) {
				e, err := (fakeProviders{t: t}).Prove(ctx, r)
				change(&e)
				e.Revision = ""
				e.Revision = revision(t, e)
				return e, err
			})
			result := runCLI(t, Providers{Observer: &fakeObserver{t: t}, Permissions: provider}, fixedNow, "test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json")
			if result.code != ExitPreconditionFailed || result.stdout != "" {
				t.Fatalf("invalid proof published: %+v", result)
			}
		})
	}
}

func TestPermissionsPublishesOnlyCompleteProof(t *testing.T) {
	result := runCLI(t, Providers{Observer: &fakeObserver{t: t}, Permissions: fakeProviders{t: t}}, fixedNow, "test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json")
	var proof bootstrap.PermissionEvidence
	if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &proof) != nil || len(proof.Grants) == 0 || proof.Schema != bootstrap.PermissionEvidenceSchemaV2 {
		t.Fatalf("proof: %+v", result)
	}
}

func TestPermissionsFailedEvaluationHasNoSuccessOutput(t *testing.T) {
	provider := permissionProofFunc(func(context.Context, PermissionRequest) (bootstrap.PermissionEvidence, error) {
		return bootstrap.PermissionEvidence{}, errors.New("synthetic evaluation failure")
	})
	result := runCLI(t, Providers{Observer: &fakeObserver{t: t}, Permissions: provider}, fixedNow, "test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json")
	if result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatalf("failed proof: %+v", result)
	}
}

func TestPermissionsCancellationAfterProofPublishesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := permissionProofFunc(func(ctx context.Context, request PermissionRequest) (bootstrap.PermissionEvidence, error) {
		proof, err := (fakeProviders{t: t}).Prove(ctx, request)
		cancel()
		return proof, err
	})
	var stdout, stderr bytes.Buffer
	code := Run([]string{"test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json"}, &stdout, &stderr,
		Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return "", nil }, Now: func() time.Time { return fixedNow }},
		Providers{Observer: &fakeObserver{t: t}, Permissions: provider})
	if code != ExitPreconditionFailed || stdout.Len() != 0 {
		t.Fatalf("canceled proof published: code=%d output=%s", code, stdout.String())
	}
}

func initialPermissionProvider(t *testing.T) permissionProofFunc {
	t.Helper()
	return permissionProofFunc(func(ctx context.Context, r PermissionRequest) (bootstrap.PermissionEvidence, error) {
		if !r.InitialOnly {
			t.Fatal("initial proof flag lost")
		}
		e, err := (fakeProviders{t: t}).Prove(ctx, r)
		if err != nil {
			return e, err
		}
		e.Schema = bootstrap.PermissionEvidenceSchemaV3
		e.Grants, e.Deferred, err = bootstrap.InitialPermissionCatalogue(r.Configuration, r.Account)
		e.Revision = ""
		e.Revision = revision(t, e)
		return e, err
	})
}

func TestPermissionsInitialEvidenceRemainsExplicitlyDeferred(t *testing.T) {
	providers := Providers{Observer: &fakeObserver{t: t}, Permissions: initialPermissionProvider(t)}
	result := runCLI(t, providers, fixedNow, "test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--initial-permissions", "--json")
	var proof bootstrap.PermissionEvidence
	if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &proof) != nil || len(proof.Deferred) == 0 || proof.Schema != bootstrap.PermissionEvidenceSchemaV3 {
		t.Fatalf("initial proof: %+v", result)
	}
}

func TestPermissionsInitialModeRejectsCompleteSchemaSubstitution(t *testing.T) {
	result := runCLI(t, Providers{Observer: &fakeObserver{t: t}, Permissions: fakeProviders{t: t}}, fixedNow, "test-harness", "permissions", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--initial-permissions", "--json")
	if result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatalf("substituted schema published: %+v", result)
	}
}

func TestInitialPermissionsPlanAndReviewKeepDeferredDecisions(t *testing.T) {
	out := filepath.Join(t.TempDir(), "initial-plan.json")
	providers := Providers{Observer: &fakeObserver{t: t}, Pricing: fakeProviders{t: t}, Permissions: initialPermissionProvider(t)}
	result := runCLI(t, providers, fixedNow, "test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--initial-permissions", "--plan-out", out)
	if result.code != ExitOK {
		t.Fatalf("staged plan: %+v", result)
	}
	encoded, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := bootstrap.ParseCompiledPlan(encoded)
	if err != nil {
		t.Fatal(err)
	}
	packet := BuildPacket(plan, fixedNow)
	if packet.ApprovalReady || len(packet.Blockers) < 3 {
		t.Fatal("pending proof not visible as blocker")
	}
	deferred := 0
	for _, step := range packet.Steps {
		for _, permission := range step.Permissions {
			if permission.Decision == "deferred" {
				deferred++
			}
		}
		for _, permission := range step.CompensationPermissions {
			if permission.Decision != "requires-proof" {
				t.Fatal("rollback permission falsely granted")
			}
		}
	}
	if deferred != len(plan.PermissionEvidence().Deferred) {
		t.Fatal("review omitted deferred permission tuples")
	}
}
