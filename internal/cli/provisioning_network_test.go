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

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type networkCLIProof struct {
	plan   provision.Plan
	number string
	until  time.Time
	valid  bool
	raw    []byte
}

func (p *networkCLIProof) ProjectNumber() string { return p.number }
func (p *networkCLIProof) JSON() []byte          { return p.raw }
func (p *networkCLIProof) ValidUntil() time.Time { return p.until }
func (p *networkCLIProof) FreshFor(plan provision.Plan, at time.Time) bool {
	return p.valid && bytes.Equal(plan.JSON(), p.plan.JSON()) && at.Before(p.until)
}

type networkCLIReader struct {
	calls  int
	fault  string
	cancel context.CancelFunc
}

func (r *networkCLIReader) ObserveNetworkReadiness(ctx context.Context, plan provision.Plan) (NetworkReadinessEvidence, error) {
	r.calls++
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > observation.MaxEvidenceLifetime {
		return nil, errors.New("unbounded read")
	}
	if r.fault == "provider" {
		return nil, errors.New("synthetic provider denial")
	}
	if r.fault == "nil" {
		return nil, nil
	}
	proof := &networkCLIProof{plan: plan, number: "123456789012", until: fixedNow.Add(time.Minute), valid: true, raw: []byte(`{"schema":"PlannedNetworkPermissionsV2"}`)}
	switch r.fault {
	case "project missing":
		proof.number = ""
	case "wrong plan":
		proof.plan = provision.Plan{}
	case "expired":
		proof.until = fixedNow
	case "invalid receipt":
		proof.raw = []byte("{")
	case "oversized receipt":
		proof.raw = append([]byte(`{"padding":"`), bytes.Repeat([]byte("a"), 128<<10)...)
		proof.raw = append(proof.raw, []byte(`"}`)...)
	case "canceled":
		r.cancel()
	}
	return proof, nil
}

func TestProvisioningNetworkCheckBindsLiveReceiptWithoutMutation(t *testing.T) {
	plan := diskCLIPlan(t)
	for _, fault := range []string{"none", "provider", "nil", "project missing", "wrong plan", "expired", "invalid receipt", "oversized receipt"} {
		t.Run(fault, func(t *testing.T) {
			reader := &networkCLIReader{fault: fault}
			got := runCLI(t, Providers{NetworkReadiness: reader}, fixedNow, "provision", "check-network", "--plan", plan, "--account", fixtureAccount, "--gcloud", "/fake/gcloud", "--json")
			if reader.calls != 1 {
				t.Fatal("missing exact provider observation", reader.calls)
			}
			if fault != "none" {
				if got.code == ExitOK || got.stdout != "" {
					t.Fatal("unsafe network readiness output", got)
				}
				return
			}
			var result struct {
				Schema, Scope, PlanSHA256, Account, Project, ProjectNumber string
				ValidUntil                                                 time.Time
				Permissions                                                json.RawMessage
				MutationAuthorized                                         bool
			}
			if got.code != ExitOK || json.Unmarshal([]byte(got.stdout), &result) != nil || result.Schema != "ProvisioningNetworkReadinessV1" || result.Scope != "network-prerequisites-only" || result.PlanSHA256 == "" || result.Account != fixtureAccount || result.ProjectNumber != "123456789012" || !result.ValidUntil.Equal(fixedNow.Add(time.Minute)) || !json.Valid(result.Permissions) || result.MutationAuthorized {
				t.Fatal("network readiness output lost binding or claimed mutation", got)
			}
		})
	}
}

func TestProvisioningNetworkCheckRejectsInputsBeforeProvider(t *testing.T) {
	plan := diskCLIPlan(t)
	for _, test := range []struct {
		account, executable string
		at                  time.Time
	}{{"other@example.invalid", "/fake/gcloud", fixedNow}, {fixtureAccount, "/fake/gcloud", fixedNow.Add(time.Hour)}, {fixtureAccount, "gcloud", fixedNow}, {fixtureAccount, "", fixedNow}} {
		reader := &networkCLIReader{}
		got := runCLI(t, Providers{NetworkReadiness: reader}, test.at, "provision", "check-network", "--plan", plan, "--account", test.account, "--gcloud", test.executable)
		if got.code == ExitOK || got.stdout != "" || reader.calls != 0 {
			t.Fatal("invalid input reached provider", got)
		}
	}
	bad := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"foreign"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := &networkCLIReader{}
	got := runCLI(t, Providers{NetworkReadiness: reader}, fixedNow, "provision", "check-network", "--plan", bad, "--account", fixtureAccount, "--gcloud", "/fake/gcloud")
	if got.code == ExitOK || got.stdout != "" || reader.calls != 0 {
		t.Fatal("corrupt plan reached provider", got)
	}
}

func TestProvisioningNetworkCheckRefusesInterruptedObservation(t *testing.T) {
	plan := diskCLIPlan(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := &networkCLIReader{fault: "canceled", cancel: cancel}
	var stdout, stderr bytes.Buffer
	code := Run([]string{"provision", "check-network", "--plan", plan, "--account", fixtureAccount, "--gcloud", "/fake/gcloud", "--json"}, &stdout, &stderr,
		Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return t.TempDir(), nil }, Now: func() time.Time { return fixedNow }}, Providers{NetworkReadiness: reader})
	if code == ExitOK || stdout.Len() != 0 || reader.calls != 1 {
		t.Fatal("interrupted observation emitted readiness", code, stdout.String(), reader.calls)
	}
}
