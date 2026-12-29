// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

type escrowAuditFunc func(context.Context, string, config.ProvisioningConfiguration) (EscrowAuditEvidence, error)

func (f escrowAuditFunc) ObserveEscrowAudit(ctx context.Context, a string, c config.ProvisioningConfiguration) (EscrowAuditEvidence, error) {
	return f(ctx, a, c)
}

type escrowAuditFixture struct {
	account, digest string
	until           time.Time
}

func (e escrowAuditFixture) SHA256() string { return strings.Repeat("a", 64) }
func (e escrowAuditFixture) Matches(a string, c host.EscrowConfiguration, now time.Time) bool {
	return a == e.account && c.SHA256() == e.digest && !now.Before(fixedNow) && now.Before(e.until)
}

func TestEscrowAuditDiagnosticRequiresFreshExactEvidence(t *testing.T) {
	for _, fault := range []string{"valid", "expired", "wrong account", "wrong configuration", "provider error", "nil evidence"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			observer := escrowAuditFunc(func(_ context.Context, account string, c config.ProvisioningConfiguration) (EscrowAuditEvidence, error) {
				calls++
				desired, err := host.RenderProvisionedEscrow(c)
				if err != nil {
					t.Fatal(err)
				}
				evidence := escrowAuditFixture{account: account, digest: desired.SHA256(), until: fixedNow.Add(time.Minute)}
				switch fault {
				case "expired":
					evidence.until = fixedNow
				case "wrong account":
					evidence.account = "other@example.invalid"
				case "wrong configuration":
					evidence.digest = strings.Repeat("b", 64)
				case "provider error":
					return nil, errors.New("synthetic provider denial")
				case "nil evidence":
					return nil, nil
				}
				return evidence, nil
			})
			manifest := escrowCLIManifest(t)
			if fault == "valid" {
				manifest = trustedEscrowCLIManifest(t, manifest)
			}
			result := runCLI(t, Providers{EscrowAudit: observer}, fixedNow,
				"provision", "escrow-audit", "--manifest", manifest, "--account", fixtureAccount, "--json")
			if calls != 1 {
				t.Fatal("unexpected observation count", calls)
			}
			if fault == "valid" {
				var document map[string]any
				if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &document) != nil ||
					document["schema"] != "EscrowAuditDiagnosticV1" || document["auditConfigurationCovered"] != true ||
					document["deliveryVerified"] != false || document["retentionVerified"] != false || document["mutationAuthorized"] != false {
					t.Fatal("audit diagnostic overstated or missing", result)
				}
				return
			}
			expected := ExitStalePlan
			if fault == "provider error" {
				expected = ExitPreconditionFailed
			}
			if result.code != expected || result.stdout != "" {
				t.Fatal("unsafe audit diagnostic on uncertain evidence", result)
			}
		})
	}
}

func TestEscrowAuditDiagnosticRequiresExplicitInputs(t *testing.T) {
	calls := 0
	observer := escrowAuditFunc(func(context.Context, string, config.ProvisioningConfiguration) (EscrowAuditEvidence, error) {
		calls++
		return nil, nil
	})
	result := runCLI(t, Providers{EscrowAudit: observer}, fixedNow,
		"provision", "escrow-audit", "--manifest", escrowCLIManifest(t), "--json")
	if result.code != ExitUsage || calls != 0 || result.stdout != "" {
		t.Fatal("missing account reached the provider", result)
	}
}
