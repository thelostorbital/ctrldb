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

const identitySnapshotFixture = `{"accounts":[{"account":"operator@example.invalid"}],"configuration":{"core":{"account":"operator@example.invalid","project":"example-project"},"auth":{"impersonate_service_account":""}},"project":{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}}`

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
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return python
}
func TestSDKIdentitySnapshotRejectsUnboundResults(t *testing.T) {
	common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
	got, err := parseSDKIdentitySnapshot([]byte(identitySnapshotFixture), common)
	if err != nil || got != common {
		t.Fatal("valid identity rejected", err)
	}
	for _, bad := range []string{"null", identitySnapshotFixture + "{}", strings.Replace(identitySnapshotFixture, `{"accounts":`, `{"version":{"Google Cloud SDK":"586.0.0"},"accounts":`, 1), strings.Replace(identitySnapshotFixture, `"accounts":`, `"Accounts":`, 1), strings.ReplaceAll(identitySnapshotFixture, "operator@example.invalid", "foreign@example.invalid"), strings.ReplaceAll(identitySnapshotFixture, "example-project", "foreign-project"), strings.ReplaceAll(identitySnapshotFixture, "123456789", "987654321"), strings.ReplaceAll(identitySnapshotFixture, "ACTIVE", "DELETE_REQUESTED"), strings.Replace(identitySnapshotFixture, `"impersonate_service_account":""`, `"impersonate_service_account":"foreign@example.invalid"`, 1), strings.Replace(identitySnapshotFixture, `"accounts":[{"account":"operator@example.invalid"}]`, `"accounts":[]`, 1)} {
		got, err := parseSDKIdentitySnapshot([]byte(bad), common)
		if err == nil || got != (commandContext{}) {
			t.Fatal("unbound identity accepted")
		}
	}
}

// The identity snapshot reads the account and project through the official
// clients only; it runs no local process, so a failing `gcloud info` does not
// affect it. Faults of the provider's identity evidence and cancellation
// refuse the snapshot without partial or private output.
func TestSDKIdentitySnapshotProcessRefusesFaults(t *testing.T) {
	for _, fault := range []string{"none", "discovery failure", "foreign account", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			installIdentitySnapshotSDK(t, c, sdk, "none")
			switch fault {
			case "discovery failure":
				// A failing local SDK is never consulted.
				scriptResponse(t, sdk, "info", "SYNTHETIC_SECRET", 1)
			case "foreign account":
				// The official userinfo read observes another principal.
				scriptResponse(t, sdk, "auth_list", `[{"account":"foreign@example.invalid"}]`, 0)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			got, err := c.readSDKIdentity(ctx, common)
			if (err == nil) != (fault == "none" || fault == "discovery failure") {
				t.Fatal(fault, err)
			}
			if err != nil && (got != (commandContext{}) || strings.Contains(err.Error(), "SYNTHETIC_SECRET")) {
				t.Fatal("partial or private output escaped")
			}
			if err == nil && got != common {
				t.Fatal("identity snapshot changed", got)
			}
		})
	}
}
