// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"path/filepath"
	"testing"
	"time"
)

type diskCLIProof struct {
	plan   provision.Plan
	id     string
	number string
	until  time.Time
	valid  bool
	raw    []byte
}

func (p *diskCLIProof) ProjectNumber() string { return p.number }
func (p *diskCLIProof) JSON() []byte          { return p.raw }
func (p *diskCLIProof) ValidUntil() time.Time { return p.until }
func (p *diskCLIProof) FreshFor(plan provision.Plan, id string, at time.Time) bool {
	return p.valid && id == p.id && string(plan.JSON()) == string(p.plan.JSON()) && at.Before(p.until)
}

type diskCLIReader struct {
	calls  []string
	fault  string
	first  *diskCLIProof
	cancel context.CancelFunc
}

func (r *diskCLIReader) ObserveDiskReadiness(ctx context.Context, plan provision.Plan, id string) (DiskReadinessEvidence, error) {
	r.calls = append(r.calls, id)
	if id == "data-disk" && r.cancel != nil {
		r.cancel()
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > observation.MaxEvidenceLifetime {
		return nil, errors.New("unbounded read")
	}
	if r.fault == "provider" && id == "data-disk" {
		return nil, errors.New("permission unavailable")
	}
	if r.fault == "nil" {
		return nil, nil
	}
	p := &diskCLIProof{plan, id, "123456789012", fixedNow.Add(time.Minute), true, []byte(`{"verified":true}`)}
	if id == "boot-disk" {
		r.first = p
	} else if r.fault == "first expires" {
		r.first.valid = false
	}
	if r.fault == "project drift" && id == "data-disk" {
		p.number = "234567890123"
	}
	if r.fault == "missing project" {
		p.number = ""
	}
	if r.fault == "wrong scope" {
		p.id = "foreign"
	}
	if r.fault == "expired" {
		p.until = fixedNow
	}
	if r.fault == "invalid receipt" {
		p.raw = []byte("{")
	}
	return p, nil
}
func diskCLIPlan(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plan.json")
	got := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if got.code != ExitOK {
		t.Fatal(got)
	}
	return path
}
func TestProvisioningDiskChecksRequireBothFreshReceipts(t *testing.T) {
	plan := diskCLIPlan(t)
	for _, fault := range []string{"none", "project drift", "missing project", "provider", "nil", "first expires", "wrong scope", "expired", "invalid receipt"} {
		t.Run(fault, func(t *testing.T) {
			reader := &diskCLIReader{fault: fault}
			got := runCLI(t, Providers{DiskReadiness: reader}, fixedNow, "provision", "check-disks", "--plan", plan, "--account", fixtureAccount, "--gcloud", "/fake/gcloud", "--json")
			if fault != "none" {
				if got.code == ExitOK || got.stdout != "" {
					t.Fatal("partial/unsafe output", got)
				}
				return
			}
			if got.code != ExitOK || len(reader.calls) != 2 || reader.calls[0] != "boot-disk" || reader.calls[1] != "data-disk" {
				t.Fatal(got, reader.calls)
			}
			var result struct {
				ProjectNumber      string
				Schema             string
				Scope              string
				ValidUntil         time.Time
				Disks              []json.RawMessage
				MutationAuthorized bool
			}
			if json.Unmarshal([]byte(got.stdout), &result) != nil || result.ProjectNumber != "123456789012" || result.Schema != "ProvisioningDiskReadinessV1" || result.Scope != "disk-prerequisites-only" || result.MutationAuthorized || len(result.Disks) != 2 || !result.ValidUntil.Equal(fixedNow.Add(time.Minute)) {
				t.Fatal("receipt lost scope/deadline", got)
			}
		})
	}
}
func TestProvisioningDiskChecksRejectInputsBeforeProvider(t *testing.T) {
	plan := diskCLIPlan(t)
	for _, test := range []struct {
		account, executable string
		at                  time.Time
	}{{"other@example.invalid", "/fake/gcloud", fixedNow}, {fixtureAccount, "/fake/gcloud", fixedNow.Add(time.Hour)}, {fixtureAccount, "gcloud", fixedNow}, {fixtureAccount, "", fixedNow}} {
		reader := &diskCLIReader{}
		got := runCLI(t, Providers{DiskReadiness: reader}, test.at, "provision", "check-disks", "--plan", plan, "--account", test.account, "--gcloud", test.executable)
		if got.code == ExitOK || got.stdout != "" || len(reader.calls) != 0 {
			t.Fatal("invalid input dispatched", got)
		}
	}
}

func TestProvisioningDiskChecksRefuseInterruptedSecondRead(t *testing.T) {
	plan := diskCLIPlan(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := &diskCLIReader{cancel: cancel}
	var stdout, stderr bytes.Buffer
	code := Run([]string{"provision", "check-disks", "--plan", plan, "--account", fixtureAccount, "--gcloud", "/fake/gcloud", "--json"}, &stdout, &stderr,
		Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return t.TempDir(), nil }, Now: func() time.Time { return fixedNow }}, Providers{DiskReadiness: reader})
	if code == ExitOK || stdout.Len() != 0 || len(reader.calls) != 2 {
		t.Fatal("interrupted observation emitted success", code, stdout.String(), reader.calls)
	}
}
