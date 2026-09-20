// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"encoding/json"
	"os"
	"testing"
)

// HostConfig is sanitized from the pinned Docker API 1.52 response. In
// particular it preserves omitted optional maps instead of inventing nulls.
func TestMongoCreatedProviderHostConfig(t *testing.T) {
	service := serviceFixture(t)
	// Preserve the historical provider fixture as captured. This test checks
	// optional-map serialization against its original recipe, not a live
	// response for the newer parent tmpfs mounts.
	var historical map[string]any
	if err := json.Unmarshal(service.body, &historical); err != nil {
		t.Fatal(err)
	}
	parents := historical["HostConfig"].(map[string]any)["Tmpfs"].(map[string]any)
	delete(parents, "/etc/mongodb")
	delete(parents, "/run/secrets")
	var encodeErr error
	service.body, encodeErr = json.Marshal(historical)
	if encodeErr != nil {
		t.Fatal(encodeErr)
	}
	data, err := os.ReadFile("testdata/mongo-created-hostconfig.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "sysctl", "storage", "missing devices", "writable TLS"} {
		t.Run(fault, func(t *testing.T) {
			var config map[string]any
			if err := json.Unmarshal(data, &config); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "sysctl":
				config["Sysctls"] = map[string]string{"net.ipv4.ip_forward": "1"}
			case "storage":
				config["StorageOpt"] = map[string]string{"size": "1G"}
			case "missing devices":
				delete(config, "Devices")
			case "writable TLS":
				delete(config["Mounts"].([]any)[2].(map[string]any), "ReadOnly")
			}
			observed := createdInspection(t, Job{body: service.body, name: service.name})
			observed["Path"] = "/usr/bin/mongod"
			observed["Mounts"].([]any)[0].(map[string]any)["RW"] = true
			observed["HostConfig"] = config
			raw, err := json.Marshal(observed)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyCreatedRecipe(raw, service.body, service.name, "/usr/bin/mongod", CreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id"})
			if (err == nil) != (fault == "none") {
				t.Fatalf("unexpected verification result: %v", err)
			}
		})
	}
}
