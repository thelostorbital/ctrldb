// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type resizeAdmissionFixture struct {
	now    time.Time
	denied bool
	size   int // pads the receipt to a live or an excessive size
}

func (g *resizeAdmissionFixture) RevalidateDeploymentOwnership(context.Context, control.DeploymentApproval) ([]byte, time.Time, error) {
	return []byte(`{"schema":"SyntheticOwnershipAdmission"}`), g.now.Add(time.Minute), nil
}
func (g *resizeAdmissionFixture) revalidateDiskGrowth(context.Context, control.DeploymentApproval) ([]byte, time.Time, error) {
	if g.denied {
		return nil, time.Time{}, errors.New("synthetic refusal")
	}
	return []byte(`{"schema":"SyntheticGrowthAdmission","cost":"` + strings.Repeat("x", g.size) + `"}`), g.now.Add(time.Minute), nil
}

func resizeJournalFixture(t *testing.T) (*ReadClient, *diskResizeJournal, *control.DeploymentOwnership, *resizeAdmissionFixture, string, string) {
	t.Helper()
	raw, err := os.ReadFile("../control/testdata/disk-growth-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDiskGrowthApproval(raw, review.OperationID, review.Account, hash, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	path, pathErr := filepath.EvalSymlinks(t.TempDir())
	if pathErr != nil {
		t.Fatal(pathErr)
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	target := sdkDiskResizeTarget{Account: review.Account, Project: review.Project, Zone: review.Zone, DiskID: review.DataDisk.ID, DiskName: review.DataDisk.Name, RequestID: "11111111-2222-4333-8444-555555555555", OldSizeGiB: review.OldSizeGiB, NewSizeGiB: review.NewSizeGiB}
	j, err := prepareDiskResizeJournal(directory, a, target, review.CreatedAt, review.CreatedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c, sdk, old := hostDiskReadFixture(t)
	clockFile := filepath.Join(t.TempDir(), "clock")
	var clockMu sync.Mutex
	var tick int64
	c.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		tick++
		now := review.CreatedAt.Add(time.Duration(tick) * time.Millisecond)
		if err := os.WriteFile(clockFile, []byte(now.Format(time.RFC3339Nano)), 0600); err != nil {
			t.Error(err)
		}
		return now
	}
	_, instance, boot, data := hostDiskFixture(t)
	replacements := strings.NewReplacer(old.Instance.Name, j.host.Instance.Name, old.Boot.Name, j.host.Boot.Name, old.Data.Name, j.host.Data.Name, old.Instance.CreatedAt.Format(time.RFC3339Nano), j.host.Instance.CreatedAt.Format(time.RFC3339Nano))
	instance = replacements.Replace(instance)
	instance = strings.Replace(instance, `"deviceName":"`+j.host.Data.Name+`"`, `"deviceName":"`+j.host.Data.Device+`"`, 1)
	scriptResponse(t, sdk, "compute_instances_describe_1001", instance, 0)
	scriptResponse(t, sdk, "compute_disks_describe_2001", capacityResponse(replacements.Replace(boot), "20", "pd-balanced"), 0)
	scriptResponse(t, sdk, "compute_disks_describe_2002", capacityResponse(replacements.Replace(data), "100", "pd-balanced"), 0)
	gate := &resizeAdmissionFixture{now: review.CreatedAt}
	store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(c.clock), review.Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: review.Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: directory, Store: store, Revalidator: gate, CLIVersion: "v0.0.0-test", Clock: c.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	})
	owner, err := control.BindDeploymentOwnership(context.Background(), manager, a.Scope())
	if err != nil {
		t.Fatal(err)
	}
	_, response, _, _ := diskResizeSubmissionFixture(t)
	var op map[string]any
	if json.Unmarshal(response, &op) != nil {
		t.Fatal("fixture")
	}
	op["targetId"] = target.DiskID
	op["targetLink"] = "https://www.googleapis.com/compute/v1/" + hostComputePath(j.host, "disks", target.DiskName)
	for _, field := range []string{"insertTime", "startTime", "endTime"} {
		op[field] = review.CreatedAt.Format(time.RFC3339Nano)
	}
	response, err = json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	python := filepath.Join(t.TempDir(), "python")
	calls := python + ".calls"
	script := fmt.Sprintf("#!/usr/bin/python3\nimport json\nfrom pathlib import Path\nwith open(%q,'a') as out: out.write('x')\nresponse=json.loads(%q)\nstamp=Path(%q).read_text()\nfor key in ['insertTime','startTime','endTime']: response[key]=stamp\nprint(json.dumps(response))\n", calls, string(response), clockFile)
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	// The official client path reaches the same program through the emulation.
	sdkInfo, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(sdkInfo), 0)
	return c, j, owner, gate, calls, sdk
}

func TestDiskResizeJournalRequiresAdmissionAndNeverRedispatches(t *testing.T) {
	for _, fault := range []string{"none", "live size", "oversize", "denied", "no owner", "canceled", "intent tampered", "capacity changed", "response collision", "transport ambiguous"} {
		t.Run(fault, func(t *testing.T) {
			c, j, owner, gate, calls, sdk := resizeJournalFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wantCalls := ""
			switch fault {
			case "none":
				wantCalls = "x"
			case "live size": // the cost evidence of live attempt 186
				gate.size, wantCalls = 200<<10, "x"
			case "oversize":
				gate.size = maxDiskGrowthAdmissionBytes
			case "denied":
				gate.denied = true
			case "no owner":
				owner = nil
			case "canceled":
				cancel()
			case "intent tampered":
				if err := os.WriteFile(j.path("intent"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "capacity changed":
				scriptResponse(t, sdk, "compute_disks_describe_2002", `{}`, 0)
			case "response collision":
				if err := os.WriteFile(j.path("response"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "transport ambiguous":
				wantCalls = "x"
				python := strings.TrimSuffix(calls, ".calls")
				script, err := os.ReadFile(python)
				if err != nil {
					t.Fatal(err)
				}
				script = append(script, []byte("import sys\nsys.stderr.write(\"synthetic-warning\")\nsys.exit(23)\n")...)
				if err := os.WriteFile(python, script, 0700); err != nil {
					t.Fatal(err)
				}
			}
			raw, submission, err := j.execute(ctx, c, owner, gate)
			if fault == "none" || fault == "live size" {
				if err != nil || submission.operationID != "3001" || len(raw) == 0 {
					t.Fatal("valid resize dispatch", err)
				}
			} else if err == nil || submission.operationID != "" {
				t.Fatal("unsafe submission admitted")
			}
			actual, _ := os.ReadFile(calls)
			if string(actual) != wantCalls {
				t.Fatal("unexpected provider writes", string(actual), wantCalls)
			}
			if fault == "transport ambiguous" {
				if len(raw) == 0 {
					t.Fatal("original response lost")
				}
				if _, err := os.Stat(j.path("response")); err != nil {
					t.Fatal("response not persisted", err)
				}
			}
			if _, _, err := j.execute(context.Background(), c, owner, gate); err == nil {
				t.Fatal("same journal redispatched")
			}
			again, _ := os.ReadFile(calls)
			if string(again) != wantCalls {
				t.Fatal("retry reached provider")
			}
			if _, err := prepareDiskResizeJournal(j.directory, j.approval, j.target, j.started, j.until); err == nil {
				t.Fatal("durable attempt reopened")
			}
		})
	}
}
