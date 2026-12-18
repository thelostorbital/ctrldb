// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func statusRecordsFixture(t *testing.T) (control.StateDirectory, string, time.Time) {
	t.Helper()
	dir, a, _ := followupRecordsFixture(t)
	op := a.Scope().OperationID
	r, err := readVerifyRecords(dir, op)
	if err != nil {
		t.Fatal(err)
	}
	at := approvedAt(a).Add(time.Minute)
	instance := instanceReadbackWire{ID: "987654321", Name: r.configuration.Instance(), Zone: "https://www.googleapis.com/compute/v1/projects/" + r.configuration.Project() + "/zones/" + r.configuration.Zone(), CreationTimestamp: approvedAt(a).Format(time.RFC3339Nano)}
	raw, _ := json.Marshal(instance)
	deps, _ := json.Marshal(struct{ Instance, Dependencies json.RawMessage }{raw, json.RawMessage(`{}`)})
	terminal := DeploymentCompletion{Schema: "DeploymentCompletionV1", OperationID: op, Released: control.ProviderObjectDescriptorV1{Generation: 123, Size: 100, TimeCreated: at}, ReleasedSHA256: strings.Repeat("a", 64), SessionSHA256: strings.Repeat("b", 64), Dependencies: deps, CompletedAt: at}
	for name, value := range map[string]any{"deployment-terminal-result": terminal, "monitoring-installed": DeploymentMonitoring{Schema: "DeploymentMonitoringV2", VM: instance.Name + ":" + instance.ID, PoliciesSHA256: strings.Repeat("c", 64), Policies: []string{"projects/example-project/alertPolicies/1"}}, "dr-transfer-created": DeploymentDRTransfer{Schema: "DeploymentDRTransferV2", Job: "transferJobs/ctrldb-example", JobBody: json.RawMessage(`{"status":"ENABLED"}`), JobSHA256: backupHash([]byte(`{"status":"ENABLED"}`))}} {
		data, _ := json.Marshal(value)
		if err := os.WriteFile(filepath.Join(dir.Path(), "deployment-storage-admission-"+op+"."+name+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, op, at.Add(time.Minute)
}

func TestStatusRecordsBindOriginalVMAndDetectChanges(t *testing.T) {
	dir, op, at := statusRecordsFixture(t)
	r, err := readStatusRecords(dir, op, at)
	if err != nil || r.instance.ID != "987654321" {
		t.Fatal("valid completion rejected", err)
	}
	path := filepath.Join(dir.Path(), "deployment-storage-admission-"+op+".monitoring-installed.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if r.unchanged(dir) {
		t.Fatal("changed records accepted")
	}
	if _, err := readStatusRecords(dir, op, at); err == nil {
		t.Fatal("changed monitoring accepted")
	}
}

func TestStatusRecordsRejectCorruptionAndIncompleteApply(t *testing.T) {
	dir, op, at := statusRecordsFixture(t)
	path := filepath.Join(dir.Path(), "deployment-storage-admission-"+op+".deployment-terminal-result.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"missing", "unknown", "duplicate", "operation", "future", "identity", "generation", "seal"} {
		t.Run(fault, func(t *testing.T) {
			raw := append([]byte(nil), original...)
			if os.WriteFile(path, raw, 0600) != nil {
				t.Fatal("restore fixture")
			}
			var c DeploymentCompletion
			if json.Unmarshal(raw, &c) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "missing":
				if os.Remove(path) != nil {
					t.Fatal("remove")
				}
			case "unknown":
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"DeploymentCompletionV1",`), raw[1:]...)
			case "operation":
				c.OperationID = "op-2222222222222222"
			case "future":
				c.CompletedAt = at.Add(time.Hour)
			case "identity":
				c.Dependencies = json.RawMessage(strings.ReplaceAll(string(c.Dependencies), "987654321", "987654322"))
			case "generation":
				c.Released.Generation = 0
			case "seal":
				c.SessionSHA256 = "invalid"
			}
			if fault != "missing" {
				if fault != "unknown" && fault != "duplicate" {
					raw, _ = json.Marshal(c)
				}
				if os.WriteFile(path, raw, 0600) != nil {
					t.Fatal("write")
				}
			}
			if _, err := readStatusRecords(dir, op, at); err == nil {
				t.Fatal("corrupt completion accepted")
			}
		})
	}
}

func TestStatusVMRequiresOriginalIdentityAndRunningState(t *testing.T) {
	target, w, at := statusMetricsFixture()
	original := ComputeIdentity{Name: target.Instance, ID: target.InstanceID, CreatedAt: at.Add(-time.Hour)}
	if statusVMCheck(*w.VM, original, at).State != "healthy" {
		t.Fatal("original running VM refused")
	}
	for _, fault := range []string{"missing", "id", "created", "stopped"} {
		vm := *w.VM
		switch fault {
		case "missing":
			vm = statusVM{}
		case "id":
			vm.ID = "111"
		case "created":
			vm.CreatedAt = at.Format(time.RFC3339Nano)
		case "stopped":
			vm.State = "TERMINATED"
		}
		if statusVMCheck(vm, original, at).State != "failed" {
			t.Fatal("unhealthy VM accepted", fault)
		}
	}
}
