// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

type escrowReaderFunc func(context.Context, string, config.ProvisioningConfiguration) (EscrowReadersEvidence, error)

func (f escrowReaderFunc) ObserveEscrowReaders(ctx context.Context, a string, c config.ProvisioningConfiguration) (EscrowReadersEvidence, error) {
	return f(ctx, a, c)
}

type escrowReaderFixture struct {
	account, digest string
	clear           bool
	covered         bool
	roles           []string
	until           time.Time
}

func (e escrowReaderFixture) SHA256() string { return strings.Repeat("a", 64) }
func (e escrowReaderFixture) Matches(a string, c host.EscrowConfiguration, now time.Time) bool {
	return a == e.account && c.SHA256() == e.digest && !now.Before(fixedNow) && now.Before(e.until)
}
func (e escrowReaderFixture) NoReaderGrants(a string, c host.EscrowConfiguration, now time.Time) bool {
	return e.clear && e.Matches(a, c, now)
}
func (e escrowReaderFixture) TrustedReadersCovered(a string, c host.EscrowConfiguration, now time.Time) bool {
	return (e.clear || e.covered) && e.Matches(a, c, now)
}
func (e escrowReaderFixture) BlockingRoles(a string, c host.EscrowConfiguration, now time.Time) []string {
	if !e.Matches(a, c, now) {
		return nil
	}
	return append([]string(nil), e.roles...)
}

func TestEscrowReadersDiagnosticRejectsIncompleteOrMismatchedEvidence(t *testing.T) {
	for _, fault := range []string{"clear", "trusted reader grants", "reader grants", "inconsistent", "expired", "wrong account", "wrong configuration", "provider error", "nil evidence"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			observer := escrowReaderFunc(func(_ context.Context, a string, c config.ProvisioningConfiguration) (EscrowReadersEvidence, error) {
				calls++
				desired, err := host.RenderProvisionedEscrow(c)
				if err != nil {
					t.Fatal(err)
				}
				e := escrowReaderFixture{account: a, digest: desired.SHA256(), clear: true, until: fixedNow.Add(time.Minute)}
				switch fault {
				case "reader grants":
					e.clear = false
					e.roles = []string{"roles/secretmanager.secretAccessor"}
				case "trusted reader grants":
					e.clear = false
					e.covered = true
					e.roles = []string{"roles/secretmanager.secretAccessor"}
				case "inconsistent":
					e.roles = []string{"roles/secretmanager.secretAccessor"}
				case "expired":
					e.until = fixedNow
				case "wrong account":
					e.account = "other@example.invalid"
				case "wrong configuration":
					e.digest = strings.Repeat("b", 64)
				case "provider error":
					return nil, errors.New("synthetic provider failure")
				case "nil evidence":
					return nil, nil
				}
				return e, nil
			})
			manifestPath := escrowCLIManifest(t)
			if fault == "trusted reader grants" {
				manifestPath = trustedEscrowCLIManifest(t, manifestPath)
			}
			result := runCLI(t, Providers{EscrowReaders: observer}, fixedNow, "provision", "escrow-readers", "--manifest", manifestPath, "--account", fixtureAccount, "--json")
			expected := ExitStalePlan
			if fault == "clear" || fault == "trusted reader grants" {
				expected = ExitOK
			}
			if fault == "reader grants" || fault == "inconsistent" || fault == "provider error" {
				expected = ExitPreconditionFailed
			}
			if calls != 1 || result.code != expected {
				t.Fatal(calls, result)
			}
			if fault == "clear" || fault == "trusted reader grants" || fault == "reader grants" {
				var out map[string]any
				if json.Unmarshal([]byte(result.stdout), &out) != nil || out["schema"] != "EscrowReaderDiagnosticV2" || out["mutationAuthorized"] != false || out["effectiveDenialVerified"] != false || out["noInheritedReaderGrants"] != (fault == "clear") || out["trustedProjectReadersCovered"] != (fault != "reader grants") {
					t.Fatal(result)
				}
				if fault == "reader grants" {
					roles, ok := out["blockingRoles"].([]any)
					if !ok || len(roles) != 1 || roles[0] != "roles/secretmanager.secretAccessor" {
						t.Fatal("blocking role omitted", result)
					}
				} else if _, ok := out["blockingRoles"]; ok {
					t.Fatal("clear diagnostic listed blocking roles", result)
				}
				if fault == "trusted reader grants" {
					roles, ok := out["observedReaderRoles"].([]any)
					if !ok || len(roles) != 1 || roles[0] != "roles/secretmanager.secretAccessor" {
						t.Fatal("trusted reader role omitted", result)
					}
				}
			} else if result.stdout != "" {
				t.Fatal("failed observation emitted evidence", result)
			}
		})
	}
}

func trustedEscrowCLIManifest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if json.Unmarshal(document.JSON(), &manifest) != nil {
		t.Fatal("manifest fixture")
	}
	escrow := manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
	escrow["trustedProjectReaders"] = []any{map[string]any{"role": "roles/secretmanager.secretAccessor", "member": "serviceAccount:app@example-project.iam.gserviceaccount.com"}}
	if err := os.WriteFile(path, escrowCLIJSON(t, manifest), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func escrowCLIJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEscrowReadersDiagnosticRequiresExplicitInputs(t *testing.T) {
	calls := 0
	observer := escrowReaderFunc(func(context.Context, string, config.ProvisioningConfiguration) (EscrowReadersEvidence, error) {
		calls++
		return nil, nil
	})
	result := runCLI(t, Providers{EscrowReaders: observer}, fixedNow, "provision", "escrow-readers", "--manifest", escrowCLIManifest(t))
	if result.code != ExitUsage || calls != 0 {
		t.Fatal(result, calls)
	}
}

func escrowCLIManifest(t *testing.T) string {
	t.Helper()
	path := provisioningCLIManifest(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "secretPrefix: ctrldb-staging", "secretPrefix: ctrldb-staging-escrow-", 1))
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
