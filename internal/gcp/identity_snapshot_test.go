// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const identitySnapshotFixture = `{"version":{"Google Cloud SDK":"586.0.0"},"accounts":[{"account":"operator@example.invalid"}],"configuration":{"core":{"account":"operator@example.invalid","project":"example-project"},"auth":{"impersonate_service_account":""}},"project":{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}}`

func installIdentitySnapshotSDK(t *testing.T, c *ReadClient, sdk string, fault string) string {
	t.Helper()
	python := filepath.Join(t.TempDir(), "python")
	raw := identitySnapshotFixture
	if fault == "foreign account" {
		raw = strings.ReplaceAll(raw, "operator@example.invalid", "foreign@example.invalid")
	}
	script := "#!/bin/sh\n" + sdkIdentityFixtureMarker + "\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\nprintf 'sdk-identity\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"\nprintf '%s' '" + raw + "'\n"
	if fault == "warning" || fault == "failure" {
		script += "printf 'SYNTHETIC_SECRET' >&2\n"
	}
	if fault == "failure" {
		script += "exit 1\n"
	}
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return python
}
func TestSDKIdentitySnapshotRejectsUnboundResults(t *testing.T) {
	common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
	got, version, err := parseSDKIdentitySnapshot([]byte(identitySnapshotFixture), common)
	if err != nil || got != common || version != "586.0.0" {
		t.Fatal("valid identity rejected", err)
	}
	for _, bad := range []string{"null", identitySnapshotFixture + "{}", strings.Replace(identitySnapshotFixture, `"version":`, `"Version":`, 1), strings.ReplaceAll(identitySnapshotFixture, "operator@example.invalid", "foreign@example.invalid"), strings.ReplaceAll(identitySnapshotFixture, "example-project", "foreign-project"), strings.ReplaceAll(identitySnapshotFixture, "123456789", "987654321"), strings.ReplaceAll(identitySnapshotFixture, "ACTIVE", "DELETE_REQUESTED"), strings.ReplaceAll(identitySnapshotFixture, "586.0.0", "1.0.0"), strings.Replace(identitySnapshotFixture, `"impersonate_service_account":""`, `"impersonate_service_account":"foreign@example.invalid"`, 1), strings.Replace(identitySnapshotFixture, `"accounts":[{"account":"operator@example.invalid"}]`, `"accounts":[]`, 1)} {
		got, v, err := parseSDKIdentitySnapshot([]byte(bad), common)
		if err == nil || got != (commandContext{}) || v != "" {
			t.Fatal("unbound identity accepted")
		}
	}
}

// The identity snapshot reads the account and project through the official
// clients; its only local process is the `gcloud info` rediscovery that keeps
// the pinned SDK runtime. Faults of that discovery, of the pinned interpreter's
// file identity and of the provider's identity evidence all refuse the
// snapshot without partial or private output. (The interpreter itself is no
// longer run, so its stderr and exit status are not inputs any more.)
func TestSDKIdentitySnapshotProcessRefusesFaults(t *testing.T) {
	for _, fault := range []string{"none", "discovery failure", "foreign account", "replacement", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			python := installIdentitySnapshotSDK(t, c, sdk, "none")
			runtime, err := discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "discovery failure":
				// The rediscovery inside the snapshot fails after the pin.
				scriptResponse(t, sdk, "info", "SYNTHETIC_SECRET", 1)
			case "foreign account":
				// The official userinfo read observes another principal.
				scriptResponse(t, sdk, "auth_list", `[{"account":"foreign@example.invalid"}]`, 0)
			case "replacement":
				// Replace the interpreter the discovered runtime pinned (the
				// fixture dispatcher), keeping its exact content: only its
				// file identity changes, which alone must refuse the run.
				pinned := runtime.python
				content, err := os.ReadFile(pinned)
				if err != nil || pinned == python || os.WriteFile(pinned+"-new", content, 0700) != nil || os.Rename(pinned+"-new", pinned) != nil {
					t.Fatal("fixture")
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			got, version, err := c.readSDKIdentity(ctx, runtime, common)
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if err != nil && (got != (commandContext{}) || version != "" || strings.Contains(err.Error(), "SYNTHETIC_SECRET")) {
				t.Fatal("partial or private output escaped")
			}
			if fault == "none" && (got != common || version != "586.0.0") {
				t.Fatal("identity snapshot changed", got, version)
			}
		})
	}
}
