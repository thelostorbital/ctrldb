// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type diskStepProvider struct {
	clock             *coordinatorClock
	directory         string
	operation         string
	fault             string
	inserts, verifies int
	cancel            context.CancelFunc
}

func (p *diskStepProvider) RevalidateDisk(_ context.Context, _ DeploymentOwnershipScope, r provision.DiskCreationRequest, _ string, e OwnershipEvidence) (time.Time, error) {
	if !e.FreshAt(p.clock.Now()) {
		return time.Time{}, errors.New("stale")
	}
	r.Body[0] = '!' // Must not change stored intent.
	if p.fault == "denied" {
		return time.Time{}, errors.New("denied")
	}
	if p.fault == "expired-before" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "authorization-missing" {
		return time.Time{}, nil
	}
	if p.fault == "authorization-expired" {
		return p.clock.Now(), nil
	}
	if p.fault == "authorization-short" || p.fault == "authorization-during-journal" {
		return p.clock.Now().Add(500 * time.Millisecond), nil
	}
	return p.clock.Now().Add(time.Minute), nil
}
func (p *diskStepProvider) InsertDisk(ctx context.Context, r provision.DiskCreationRequest, id string) ([]byte, error) {
	p.inserts++
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Minute {
		return nil, errors.New("unbounded authorization")
	}
	if p.fault == "authorization-short" && time.Until(deadline) > 500*time.Millisecond {
		return nil, errors.New("authorization deadline extended")
	}
	path := filepath.Join(p.directory, "deployment-disk-"+p.operation+"-"+r.ResourceID+".intent.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var intent struct {
		RequestID string
		Request   provision.DiskCreationRequest
	}
	if json.Unmarshal(raw, &intent) != nil || intent.RequestID != id || !json.Valid(intent.Request.Body) || !json.Valid(r.Body) {
		return nil, errors.New("intent missing before dispatch")
	}
	p.clock.Advance(time.Second)
	if p.fault == "canceled" {
		p.cancel()
	}
	if p.fault == "expired-after" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "intent-replaced" {
		if err := os.Rename(path, path+".old"); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return nil, err
		}
	}
	if p.fault == "transport" {
		return []byte(`{"id":"12345"}`), errors.New("SYNTHETIC_SECRET_PROVIDER_ERROR")
	}
	return []byte(`{"id":"12345"}`), nil
}
func (p *diskStepProvider) VerifyDisk(_ context.Context, _ provision.DiskCreationRequest, _ string, raw []byte, _, _ time.Time) ([]byte, error) {
	p.verifies++
	if string(raw) != `{"id":"12345"}` {
		return nil, errors.New("response changed")
	}
	raw[0] = '!'
	if p.fault == "verification" {
		return []byte(`{"operation":"12345"}`), errors.New("verification failed")
	}
	if p.fault == "expired-verification" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "backward-verification" {
		p.clock.Advance(-time.Second)
	}
	return []byte(`{"originalDiskId":"12345","verified":true}`), nil
}
func TestDeploymentDiskPersistsOriginalAttemptAndNeverResends(t *testing.T) {
	for _, fault := range []string{"none", "canceled-final-journal", "denied", "authorization-missing", "authorization-expired", "authorization-short", "authorization-during-journal", "expired-before", "existing-intent", "existing-result", "existing-verification", "existing-verified", "result-after-intent", "transport", "canceled", "expired-after", "intent-replaced", "verification", "expired-verification", "backward-verification"} {
		t.Run(fault, func(t *testing.T) {
			o, _, clock := deploymentOptions(t)
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { stopDeploymentManager(t, manager) })
			owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Second)
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider := &diskStepProvider{clock: clock, directory: directory.path, operation: o.Record.OperationID, fault: fault, cancel: cancel}
			request := provision.DiskCreationRequest{ResourceID: "data-disk", Project: o.Record.Project, Zone: "us-central1-a", Body: json.RawMessage(`{"name":"example-disk"}`)}
			stepClock := clock.Now
			if fault == "authorization-during-journal" || fault == "result-after-intent" {
				advanced := false
				stepClock = func() time.Time {
					intent := filepath.Join(directory.path, "deployment-disk-"+o.Record.OperationID+"-data-disk.intent.json")
					if _, err := os.Stat(intent); err == nil && !advanced {
						advanced = true
						if fault == "authorization-during-journal" {
							clock.Advance(time.Second)
						} else {
							path := filepath.Join(directory.path, "deployment-disk-"+o.Record.OperationID+"-data-disk.result.json")
							if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
					return clock.Now()
				}
			}
			if fault == "canceled-final-journal" {
				stepClock = func() time.Time {
					path := filepath.Join(directory.path, "deployment-disk-"+o.Record.OperationID+"-data-disk.verified.json")
					if _, err := os.Stat(path); err == nil {
						cancel()
					}
					return clock.Now()
				}
			}
			step, err := newDeploymentDiskStep(owner, request, directory, provider, stepClock)
			if err != nil {
				t.Fatal(err)
			}
			prefix := filepath.Join(directory.path, "deployment-disk-"+o.Record.OperationID+"-data-disk.")
			if strings.HasPrefix(fault, "existing-") {
				kind := strings.TrimPrefix(fault, "existing-")
				if err := os.WriteFile(prefix+kind+".json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			response, err := step.Execute(ctx)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(prefix + "verified.json"); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("failed step completed")
			}
			before := fault == "authorization-during-journal" || fault == "denied" || fault == "authorization-missing" || fault == "authorization-expired" || fault == "expired-before" || fault == "existing-intent" || fault == "existing-result" || fault == "existing-verification" || fault == "existing-verified" || fault == "result-after-intent"
			expected := 1
			if before {
				expected = 0
			}
			if provider.inserts != expected {
				t.Fatal("unexpected insertion count", provider.inserts)
			}
			if !before && string(response) != `{"id":"12345"}` {
				t.Fatal("partial response lost")
			}
			if !before && fault != "intent-replaced" {
				raw, err := os.ReadFile(prefix + "result.json")
				if err != nil || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
					t.Fatal("original result not safely saved", err)
				}
			}
			if fault == "verification" {
				attempt, readErr := os.ReadFile(prefix + "verification.json")
				var record struct {
					Evidence  []byte
					Succeeded bool
				}
				if readErr != nil || json.Unmarshal(attempt, &record) != nil || record.Succeeded || string(record.Evidence) != `{"operation":"12345"}` {
					t.Fatal("partial verification lost", readErr)
				}
			}
			if fault != "none" && len(step.JSON()) != 0 {
				t.Fatal("failed operation granted completion")
			}
			if fault != "none" && fault != "existing-verified" && fault != "canceled-final-journal" {
				if _, err := os.Stat(prefix + "verified.json"); !os.IsNotExist(err) {
					t.Fatal("failure marked verified")
				}
			}
			if _, err := step.Execute(context.Background()); err == nil || provider.inserts != expected {
				t.Fatal("step resent")
			}
		})
	}
}
