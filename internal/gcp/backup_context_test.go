// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type backupAccessSDKFixture struct {
	Target   sdkIAMContextTarget
	Response string
}

func backupContextFixture(t *testing.T, target sdkIAMContextTarget, raw string) string {
	t.Helper()
	var old iamTroubleshootWire
	if json.Unmarshal([]byte(raw), &old) != nil {
		t.Fatal("fixture")
	}
	return iamContextFixture(t, target, old.Overall, old.Allow.State, old.Deny.State, "PAB_ACCESS_STATE_NOT_ENFORCED")
}
func backupAccessSDKRow(t *testing.T, common commandContext, probe IAMProbe, raw string) backupAccessSDKFixture {
	target := sdkIAMContextTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, Probe: probe}
	return backupAccessSDKFixture{target, backupContextFixture(t, target, raw)}
}

// A fake interpreter behind the real process boundary requires each exact JSON
// target. Unknown tuples fail instead of returning a generic permission grant.
func installBackupAccessSDK(t *testing.T, c *ReadClient, sdk string, rows []backupAccessSDKFixture, guards ...deploymentDeletionGuardRequest) string {
	t.Helper()
	// The same decisions answer the official Troubleshooter client.
	registerIAMContextRows(t, sdk, rows)
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\nprintf 'sdk-context\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"\ncase \"$6\" in\n"
	seen := map[string]bool{}
	for _, row := range rows {
		raw, err := json.Marshal(row.Target)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(raw)] || strings.Contains(string(raw), "'") || strings.Contains(row.Response, "'") {
			t.Fatal("ambiguous fixture")
		}
		seen[string(raw)] = true
		script += "'" + string(raw) + "') printf '%s' '" + row.Response + "';;\n"
	}
	for offset := 0; offset < len(rows); offset += 16 {
		part := rows[offset:min(offset+16, len(rows))]
		batch := sdkIAMContextBatchTarget{Account: part[0].Target.Account, Project: part[0].Target.Project, ProjectNumber: part[0].Target.ProjectNumber}
		var responses []string
		same := true
		for _, row := range part {
			same = same && row.Target.Account == batch.Account && row.Target.Project == batch.Project && row.Target.ProjectNumber == batch.ProjectNumber
			batch.Probes = append(batch.Probes, row.Target.Probe)
			responses = append(responses, row.Response)
		}
		if same {
			raw, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			script += "'" + string(raw) + "') printf '%s' '[" + strings.Join(responses, ",") + "]';;\n"
		}
	}
	if len(rows) >= 2 && rows[0].Target.Probe.StepID == "deployment-ownership" {
		first := rows[0].Target
		bucket := strings.TrimPrefix(first.Probe.FullResourceName, "//storage.googleapis.com/projects/_/buckets/")
		objectPrefix := "projects/_/buckets/" + bucket + "/objects/locks/"
		object := rows[1].Target.Probe.ResourceName
		if !strings.HasPrefix(object, objectPrefix) || !strings.HasSuffix(object, ".json") {
			t.Fatal("control delete fixture target")
		}
		target := sdkControlDeletePermissionTarget{Account: first.Account, Project: first.Project, ProjectNumber: first.ProjectNumber, Bucket: bucket, Environment: strings.TrimSuffix(strings.TrimPrefix(object, objectPrefix), ".json")}
		if !target.valid() {
			t.Fatal("control delete fixture identity")
		}
		raw, _ := json.Marshal(target)
		script += "'" + string(raw) + "') printf '%s' '" + controlDeletePermissionFixture(t, target) + "';;\n"
	}
	if len(rows) > 0 {
		script = strings.Replace(script, "#!/bin/sh\n", "#!/bin/sh\n"+sdkIdentityFixtureMarker+"\n", 1)
		first := rows[0].Target
		identityTarget, _ := json.Marshal(sdkIdentitySnapshotTarget{Account: first.Account, Project: first.Project})
		prefix, _ := json.Marshal(map[string]any{"version": map[string]string{"Google Cloud SDK": "560.0.0"}, "accounts": []map[string]string{{"account": first.Account}}, "configuration": map[string]any{"core": map[string]string{"account": first.Account, "project": first.Project}, "auth": map[string]string{"impersonate_service_account": ""}}})
		if strings.Contains(c.boundary.resolvedExecutable, "'") {
			t.Fatal("unsafe fixture path")
		}
		script += "'" + string(identityTarget) + "') project=$('" + c.boundary.resolvedExecutable + "' projects describe " + first.Project + "); test $? -eq 0 || exit 9; printf '%s%s%s' '" + strings.TrimSuffix(string(prefix), "}") + ",\"project\":' \"$project\" '}';;\n"

		for _, guard := range guards {
			target, _ := json.Marshal(sdkIdentitySnapshotTarget{Account: first.Account, Project: first.Project, Guard: &sdkIdentityGuardTarget{guard.ProjectNumber, guard.PolicyID}})
			script += "'" + string(target) + "') project=$('" + c.boundary.resolvedExecutable + "' projects describe " + first.Project + "); test $? -eq 0 || exit 9; guard=$('" + c.boundary.resolvedExecutable + "' iam policies get " + guard.PolicyID + "); test $? -eq 0 || exit 9; printf '%s%s%s%s%s' '{\"identity\":" + strings.TrimSuffix(string(prefix), "}") + ",\"project\":' \"$project\" '},\"guard\":' \"$guard\" '}';;\n"
		}
	}
	script += "*) exit 9;;\nesac\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
	scriptResponse(t, sdk, "info", string(info), 0)
	return python
}

func TestBackupContextRequiresKnownBoundaryAndDistinctEnforcement(t *testing.T) {
	target := testIAMContextTarget()
	for _, test := range []struct {
		overall, allow, deny, boundary string
		expected                       backupAccessExpectation
		pass                           bool
	}{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED", backupAccessGranted, true},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ENFORCED", backupAccessGranted, true},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", backupAccessGranted, false},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", backupAccessDenied, false},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", backupAccessNoGrant, false},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", "NOT_ALLOWED", backupAccessDenied, true},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "NOT_ALLOWED", backupAccessNoGrant, true},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", "UNKNOWN_INFO", backupAccessDenied, false},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "UNKNOWN_INFO", backupAccessNoGrant, false},
		{"CANNOT_ACCESS", "UNKNOWN_INFO", "DENIED", "ALLOWED", backupAccessDenied, false},
		{"CANNOT_ACCESS", "NOT_GRANTED", "UNKNOWN_INFO", "ALLOWED", backupAccessNoGrant, false},
	} {
		raw := iamContextFixture(t, target, test.overall, "ALLOW_ACCESS_STATE_"+test.allow, "DENY_ACCESS_STATE_"+test.deny, "PAB_ACCESS_STATE_"+test.boundary)
		got, err := parseBackupAccessDecision([]byte(raw), target, test.expected)
		if (err == nil) != test.pass {
			t.Fatal(test, err)
		}
		if test.pass && (got.Boundary == "" || got.Evaluation.Decision.Tuple.Principal != target.Probe.Principal) {
			t.Fatal("full decision evidence lost")
		}
		if !test.pass && got != (backupAccessDecision{}) {
			t.Fatal("partial evidence escaped")
		}
	}
	raw := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	for _, bad := range []string{strings.Replace(raw, "operator@example.invalid", "foreign@example.invalid", 1), strings.Replace(raw, `"name":"projects/example-project"`, `"name":"projects/foreign-project"`, 1), strings.Replace(raw, `"boundary":`, `"Boundary":`, 1), strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":""`, 1), raw + `{}`} {
		if _, err := parseBackupAccessDecision([]byte(bad), target, backupAccessGranted); err == nil {
			t.Fatal("unbound response accepted")
		}
	}
}

func TestBackupContextSecretVersionNumericMapping(t *testing.T) {
	target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{Principal: "writer@example-project.iam.gserviceaccount.com", Permission: "secretmanager.versions.access", FullResourceName: "//secretmanager.googleapis.com/projects/123456789/secrets/example-secret", ResourceName: "projects/123456789/secrets/example-secret/versions/2", ResourceType: "secretmanager.googleapis.com/SecretVersion", ResourceService: "secretmanager.googleapis.com"}}
	if !target.valid() {
		t.Fatal("closed numeric secret version refused")
	}
	for name, mutate := range map[string]func(*sdkIAMContextTarget){
		"foreign mapping": func(t *sdkIAMContextTarget) { t.ProjectNumber = "987654321" },
		"missing mapping": func(t *sdkIAMContextTarget) { t.ProjectNumber = "" },
		"alias": func(t *sdkIAMContextTarget) {
			t.Probe.ResourceName = strings.TrimSuffix(t.Probe.ResourceName, "2") + "latest"
		},
		"different parent":  func(t *sdkIAMContextTarget) { t.Probe.FullResourceName += "-other" },
		"parent permission": func(t *sdkIAMContextTarget) { t.Probe.Permission = "secretmanager.secrets.delete" },
		"wrong type":        func(t *sdkIAMContextTarget) { t.Probe.ResourceType = "secretmanager.googleapis.com/Secret" },
	} {
		bad := target
		mutate(&bad)
		if bad.valid() {
			t.Fatal("unsafe version context admitted", name)
		}
	}
}

// The reader pins the discovered SDK runtime and answers each decision through
// the official Troubleshooter client. A replaced pinned interpreter, a failed
// or foreign identity observation and cancellation all refuse without partial
// or private output. (No interpreter process serves decisions any more, so its
// stderr and exit status are not inputs.)
func TestBackupContextReaderPinsRuntimeAndRefusesProcessFaults(t *testing.T) {
	for _, fault := range []string{"none", "canceled", "provider failure", "identity drift", "replacement"} {
		t.Run(fault, func(t *testing.T) {
			// Runtime discovery launches the instrumented Go fixture. Keep its setup
			// allowance separate from the permission request under test.
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			common := commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"}
			p := testIAMContextTarget().Probe
			row := backupAccessSDKRow(t, common, p, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"))
			installBackupAccessSDK(t, c, sdk, []backupAccessSDKFixture{row})
			switch fault {
			case "provider failure":
				// The project identity read that precedes the decision fails.
				scriptResponse(t, sdk, "projects_describe_example-project", "SYNTHETIC_SECRET", 1)
			case "identity drift":
				scriptResponse(t, sdk, "auth_list", `[{"account":"foreign@example.invalid"}]`, 0)
			}
			reader, err := c.prepareBackupAccessReader(context.Background(), common)
			if err != nil {
				t.Fatal(err)
			}
			reader.request.Timeout = time.Second
			if fault == "replacement" {
				// Replace the pinned interpreter with identical content: only its
				// file identity changes, which alone must refuse the read.
				pinned := reader.runtime.python
				content, err := os.ReadFile(pinned)
				if err != nil || os.WriteFile(pinned+"-replacement", content, 0700) != nil || os.Rename(pinned+"-replacement", pinned) != nil {
					t.Fatal("fixture")
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := reader.readDecision(ctx, backupAccessProbe{p, backupAccessGranted})
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if err != nil && (got != (backupAccessDecision{}) || strings.Contains(fmt.Sprint(err), "SYNTHETIC_SECRET")) {
				t.Fatal("partial or private output escaped")
			}
			log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "none" && strings.Count(string(log), "sdk-context") != 1 {
				t.Fatal("decision not read through the Troubleshooter client")
			}
			if fault != "none" && strings.Contains(string(log), "sdk-context") {
				t.Fatal("refused read reached the Troubleshooter")
			}
		})
	}
}

// Legacy fixture input only; no production reader accepts this projection.
type iamTroubleshootWire struct {
	Overall string `json:"overallAccessState"`
	Allow   struct {
		State string `json:"allowAccessState"`
	} `json:"allowPolicyExplanation"`
	Deny struct {
		State string `json:"denyAccessState"`
	} `json:"denyPolicyExplanation"`
}
