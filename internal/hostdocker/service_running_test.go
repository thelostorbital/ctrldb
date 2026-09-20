// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRunningMongoServiceRequiresOriginalStartAndConfiguration(t *testing.T) {
	service := serviceFixture(t)
	now := time.Now().UTC()
	created := now.Add(-time.Minute)
	start := now.Add(-time.Second)
	receipt := ServiceStartReceipt{Schema: "HostMongoServiceStartV1", Creation: ServiceCreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id", Name: service.name, ServiceSHA256: service.digest}, ProviderCreatedAt: created, ObservedAt: now, ProviderAcknowledged: true}
	for _, fault := range []string{"none", "restart", "changed start", "creation", "TLS writable", "OOM", "paused", "PID", "finished", "command"} {
		t.Run(fault, func(t *testing.T) {
			fixture := createdInspection(t, Job{body: service.body, name: service.name})
			fixture["Created"] = created.Format(time.RFC3339Nano)
			fixture["Path"] = "/usr/bin/mongod"
			fixture["Mounts"].([]any)[0].(map[string]any)["RW"] = true
			state := fixture["State"].(map[string]any)
			state["Status"], state["Running"], state["Pid"], state["StartedAt"] = "running", true, 123, start.Format(time.RFC3339Nano)
			switch fault {
			case "restart":
				fixture["RestartCount"] = 1
			case "changed start":
				state["StartedAt"] = now.Add(time.Second).Format(time.RFC3339Nano)
			case "creation":
				fixture["Created"] = created.Add(-time.Second).Format(time.RFC3339Nano)
			case "TLS writable":
				fixture["Mounts"].([]any)[2].(map[string]any)["RW"] = true
			case "OOM":
				state["OOMKilled"] = true
			case "paused":
				state["Status"], state["Paused"] = "paused", true
			case "PID":
				state["Pid"] = 0
			case "finished":
				state["FinishedAt"] = now.Format(time.RFC3339Nano)
			case "command":
				fixture["Path"] = "/bin/sh"
			}
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := verifyRunningService(data, service, receipt, now)
			if fault == "none" {
				if err != nil || proof.PID != 123 || !proof.ProviderStartedAt.Equal(start) {
					t.Fatal("running service proof missing")
				}
			} else if err == nil {
				t.Fatal("changed service accepted")
			}
		})
	}
}
