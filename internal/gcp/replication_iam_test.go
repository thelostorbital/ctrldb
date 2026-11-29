// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func replicationIAMFixture(t *testing.T, target sdkReplicationIAMTarget, raw, boundary string) string {
	t.Helper()
	var old iamTroubleshootWire
	if json.Unmarshal([]byte(raw), &old) != nil {
		t.Fatal("fixture")
	}
	var d projectIAMDecision
	d.Tuple.Principal, d.Tuple.Resource, d.Tuple.Permission = target.Principal, target.Resource, target.Permission
	d.Overall, d.Allow, d.Deny, d.Boundary = old.Overall, old.Allow.State, old.Deny.State, boundary
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
func replicationIAMFixtureTarget() sdkReplicationIAMTarget {
	return sdkReplicationIAMTarget{"operator@example.invalid", "example-project", "writer@example-project.iam.gserviceaccount.com", "storagetransfer.jobs.run", "//cloudresourcemanager.googleapis.com/projects/example-project"}
}

func TestReplicationIAMClosedTargetsAndCompleteDecisions(t *testing.T) {
	target := replicationIAMFixtureTarget()
	if !target.valid() {
		t.Fatal("target")
	}
	raw := replicationIAMFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"), "PAB_ACCESS_STATE_NOT_ENFORCED")
	if _, err := parseReplicationIAM([]byte(raw), target, backupAccessGranted); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO", 1),
		strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_NOT_ENFORCED"`, `"boundary":""`, 1),
		strings.Replace(raw, "storagetransfer.jobs.run", "storagetransfer.jobs.delete", 1),
		strings.Replace(raw, "writer@example-project.iam.gserviceaccount.com", "foreign@example-project.iam.gserviceaccount.com", 1),
		strings.Replace(raw, `"boundary":`, `"Boundary":`, 1), raw + `{}`,
		backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"),
	} {
		if _, err := parseReplicationIAM([]byte(bad), target, backupAccessGranted); err == nil {
			t.Fatal("incomplete/unbound response admitted")
		}
	}
	for _, test := range []struct {
		allow, deny, boundary string
		pass                  bool
	}{
		{"NOT_GRANTED", "NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED", true},
		{"NOT_GRANTED", "NOT_DENIED", "PAB_ACCESS_STATE_UNKNOWN_INFO", false},
		{"GRANTED", "DENIED", "PAB_ACCESS_STATE_ALLOWED", false},
		{"GRANTED", "NOT_DENIED", "PAB_ACCESS_STATE_NOT_ALLOWED", false},
	} {
		d := replicationIAMFixture(t, target, backupAccessWire("CANNOT_ACCESS", test.allow, test.deny), test.boundary)
		_, err := parseReplicationIAM([]byte(d), target, backupAccessNoGrant)
		if (err == nil) != test.pass {
			t.Fatal(test, err)
		}
	}
	for _, mutate := range []func(*sdkReplicationIAMTarget){
		func(t *sdkReplicationIAMTarget) { t.Permission = "secretmanager.versions.access" },
		func(t *sdkReplicationIAMTarget) { t.Resource += "/jobs/test" },
		func(t *sdkReplicationIAMTarget) { t.Project = "foreign-project" },
		func(t *sdkReplicationIAMTarget) { t.Principal = "allUsers" },
		func(t *sdkReplicationIAMTarget) { t.Account = "" },
	} {
		bad := target
		mutate(&bad)
		if bad.valid() {
			t.Fatal("expanded target admitted")
		}
	}
	target.Permission = "iam.serviceAccounts.getAccessToken"
	for _, leaf := range []string{"123456789012345678901", "writer@example-project.iam.gserviceaccount.com"} {
		target.Resource = "//iam.googleapis.com/projects/example-project/serviceAccounts/" + leaf
		if !target.valid() {
			t.Fatal("valid identity target refused")
		}
	}
	for _, resource := range []string{"//iam.googleapis.com/projects/-/serviceAccounts/123456789", "//iam.googleapis.com/projects/foreign-project/serviceAccounts/123456789", "//iam.googleapis.com/projects/example-project/serviceAccounts/writer@foreign-project.iam.gserviceaccount.com"} {
		target.Resource = resource
		if target.valid() {
			t.Fatal("foreign identity admitted")
		}
	}
}

func installReplicationIAMSDK(t *testing.T, c *ReadClient, sdk string, responses map[string][]string) string {
	t.Helper()
	// The same sequences answer the official Troubleshooter client.
	registerReplicationDecisions(t, sdk, responses)
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\nprintf 'sdk-replication-iam\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"\ncase \"$6\" in\n"
	keys := make([]string, 0, len(responses))
	for k := range responses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, key := range keys {
		if strings.Contains(key, "'") || len(responses[key]) == 0 {
			t.Fatal("fixture target")
		}
		counter := "$CLOUDSDK_CONFIG/replication-" + strconv.Itoa(i)
		script += "'" + key + "') n=0; if [ -f \"" + counter + "\" ]; then n=$(cat \"" + counter + "\"); fi; n=$((n+1)); printf '%s' \"$n\" > \"" + counter + "\"; case \"$n\" in\n"
		for index, raw := range responses[key] {
			if strings.Contains(raw, "'") {
				t.Fatal("fixture response")
			}
			script += strconv.Itoa(index+1) + ") printf '%s' '" + raw + "';;\n"
		}
		script += "*) exit 9;;\nesac;;\n"
	}
	script += "*) exit 9;;\nesac\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return python
}

func TestReplicationIAMBridgePinsRuntimeAndRejectsCancellation(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '{}'\n")
	target := replicationIAMFixtureTarget()
	if _, err := c.boundary.runSDKReplicationIAM(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKReplicationIAM(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKReplicationIAM(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement admitted")
	}
}
func TestReplicationIAMReaderRefusesProviderFailure(t *testing.T) {
	for _, fault := range []string{"warning", "failure", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			// Runtime discovery launches the fixture gcloud, which alone can take
			// about a second; the hung program below still outlasts this limit.
			c, sdk := testReadClient(t, "valid", 2*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			target := replicationIAMFixtureTarget()
			key, _ := json.Marshal(target)
			raw := replicationIAMFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"), "PAB_ACCESS_STATE_ALLOWED")
			python := installReplicationIAMSDK(t, c, sdk, map[string][]string{string(key): {raw}})
			script, _ := os.ReadFile(python)
			switch fault {
			case "warning":
				script = append(script, []byte("printf 'SYNTHETIC_SECRET' >&2\n")...)
			case "failure":
				script = append(script, []byte("exit 1\n")...)
			case "timeout":
				script = append(script, []byte("exec sleep 3\n")...)
			}
			if err := os.WriteFile(python, script, 0700); err != nil {
				t.Fatal(err)
			}
			reader, err := c.prepareBackupAccessReader(context.Background(), commandContext{account: target.Account, project: target.Project, projectNumber: "123456789"})
			if err != nil {
				t.Fatal(err)
			}
			if fault == "timeout" {
				reader.request.Timeout = 20 * time.Millisecond
			}
			d, err := reader.readReplicationDecision(context.Background(), backupReplicationProbe{target.Principal, target.Permission, target.Resource, backupAccessGranted})
			if err == nil || d != (projectIAMDecision{}) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe provider result", err)
			}
		})
	}
}
