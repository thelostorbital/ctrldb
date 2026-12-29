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
)

type planningMetadataObserver struct{}
type planningMetadataEvidence struct{ account, project, zone string }

func (e planningMetadataEvidence) JSON() []byte {
	data, _ := json.Marshal(struct {
		Schema     string    `json:"schema"`
		Account    string    `json:"account"`
		Project    string    `json:"project"`
		Zone       string    `json:"zone"`
		SHA256     string    `json:"sha256"`
		ObservedAt time.Time `json:"observedAt"`
		ValidUntil time.Time `json:"validUntil"`
	}{"BootMetadataReviewV1", e.account, e.project, e.zone, strings.Repeat("a", 64), fixedNow, fixedNow.Add(time.Minute)})
	return data
}
func (e planningMetadataEvidence) FreshFor(account, project, zone string, now time.Time) bool {
	return account == e.account && project == e.project && zone == e.zone && !now.Before(fixedNow) && now.Before(fixedNow.Add(time.Minute))
}
func (planningMetadataObserver) ObserveBootMetadata(_ context.Context, account, project, zone string) (BootMetadataEvidence, error) {
	return planningMetadataEvidence{account, project, zone}, nil
}

type metadataObserverFunc func(context.Context, string, string, string) (BootMetadataEvidence, error)

func (f metadataObserverFunc) ObserveBootMetadata(ctx context.Context, account, project, zone string) (BootMetadataEvidence, error) {
	return f(ctx, account, project, zone)
}

type metadataEvidenceFunc func(string, string, string, time.Time) bool

func (f metadataEvidenceFunc) JSON() []byte {
	return planningMetadataEvidence{fixtureAccount, "example-project", "us-central1-a"}.JSON()
}

func (f metadataEvidenceFunc) FreshFor(account, project, zone string, now time.Time) bool {
	return f(account, project, zone, now)
}
func TestProvisioningPlanRefusesUnverifiedInheritedMetadata(t *testing.T) {
	for _, fault := range []string{"read failure", "empty", "wrong account", "wrong project", "wrong zone", "expired", "expires before write"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plan.json")
			observed := 0
			checked := 0
			reader := metadataObserverFunc(func(_ context.Context, account, project, zone string) (BootMetadataEvidence, error) {
				observed++
				if fault == "read failure" {
					return nil, errors.New("synthetic metadata refusal")
				}
				if fault == "empty" {
					return nil, nil
				}
				evidence := planningMetadataEvidence{account, project, zone}
				switch fault {
				case "wrong account":
					evidence.account = "foreign@example.invalid"
				case "wrong project":
					evidence.project = "foreign-project"
				case "wrong zone":
					evidence.zone = "us-central1-b"
				}
				return metadataEvidenceFunc(func(a, p, z string, now time.Time) bool {
					checked++
					if fault == "expired" || fault == "expires before write" && checked > 1 {
						return false
					}
					return evidence.FreshFor(a, p, z, now)
				}), nil
			})
			result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: reader}, fixedNow,
				"provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
			if result.code == ExitOK || observed != 1 {
				t.Fatal("metadata refusal bypassed", result, observed)
			}
			if fault == "expires before write" && checked != 2 {
				t.Fatal("write boundary was not revalidated", checked)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("refused metadata produced artifact", err)
			}
		})
	}
}

func TestProvisioningPlanCancellationAfterMetadataWritesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "plan.json")
	reader := metadataObserverFunc(func(_ context.Context, account, project, zone string) (BootMetadataEvidence, error) {
		cancel()
		return planningMetadataEvidence{account, project, zone}, nil
	})
	var stdout, stderr bytes.Buffer
	code := Run([]string{"provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path}, &stdout, &stderr,
		Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return t.TempDir(), nil }, Now: func() time.Time { return fixedNow }},
		Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: reader})
	if code != ExitStalePlan {
		t.Fatal("cancellation did not refuse plan", code, stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("canceled plan wrote artifact", err)
	}
}
