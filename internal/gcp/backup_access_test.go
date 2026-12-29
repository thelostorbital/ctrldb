// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func backupAccessWire(overall, allow, deny string) string {
	return fmt.Sprintf(`{"overallAccessState":%q,"allowPolicyExplanation":{"allowAccessState":%q},"denyPolicyExplanation":{"denyAccessState":%q}}`, overall, "ALLOW_ACCESS_STATE_"+allow, "DENY_ACCESS_STATE_"+deny)
}

func TestBackupAccessRequiresExplicitDeny(t *testing.T) {
	for _, test := range []struct {
		overall, allow, deny string
		expect               backupAccessExpectation
		pass                 bool
	}{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", backupAccessGranted, true},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", backupAccessDenied, true},
		{"CANNOT_ACCESS", "NOT_GRANTED", "DENIED", backupAccessDenied, true},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", backupAccessDenied, false},
		{"CANNOT_ACCESS", "UNKNOWN_INFO", "DENIED", backupAccessDenied, false},
		{"CANNOT_ACCESS", "GRANTED", "UNKNOWN_CONDITIONAL", backupAccessDenied, false},
		{"CAN_ACCESS", "GRANTED", "DENIED", backupAccessGranted, false},
		{"UNKNOWN_INFO", "GRANTED", "DENIED", backupAccessDenied, false},
	} {
		target := testIAMContextTarget()
		got, err := parseBackupAccessDecision([]byte(backupContextFixture(t, target, backupAccessWire(test.overall, test.allow, test.deny))), target, test.expect)
		if (err == nil) != test.pass {
			t.Fatal("wrong enforcement decision", test, err)
		}
		if !test.pass && got != (backupAccessDecision{}) {
			t.Fatal("partial decision exposed")
		}
	}
	for _, raw := range []string{"null", `{"overallAccessState":"CANNOT_ACCESS"}`, strings.Replace(backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED"), "denyAccessState", "DenyAccessState", 1), backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED") + " {}"} {
		if _, err := parseBackupAccessDecision([]byte(raw), testIAMContextTarget(), backupAccessDenied); err == nil {
			t.Fatal("malformed result accepted")
		}
	}
}

func TestBackupAccessMatrixAndConnectedRead(t *testing.T) {
	// Provider stderr ("SDK warning") exists only at the legacy process
	// boundary, covered by its process tests until that branch is deleted.
	for _, fault := range []string{"none", "unknown tag evaluation", "unknown allow membership", "unknown writer tag evaluation", "writer tag drift", "writer hidden deny", "writer SDK unavailable", "unknown grant membership", "unknown no-grant membership", "only missing allow", "unknown boundary", "missing boundary", "wrong context", "other writer deletion granted"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			client.evidenceTTL = 5 * time.Minute
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			r := backupConfigurationFixture(t, sdk)
			probes, err := backupAccessProbes("operator@example.invalid", r)
			if err != nil {
				t.Fatal(err)
			}
			if len(probes) != 56 {
				t.Fatal("matrix omitted or duplicated identity/permission", len(probes))
			}
			responses := []backupAccessSDKFixture{}
			common := commandContext{account: "operator@example.invalid", project: r.Home.Configuration.Project(), projectNumber: r.Home.ProjectNumber}
			for _, probe := range probes {
				wire := backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED")
				if probe.Expectation == backupAccessGranted {
					wire = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
				} else if probe.Expectation == backupAccessNoGrant || fault == "only missing allow" {
					wire = backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
				}
				if probe.Probe.Permission == "storage.objects.delete" {
					// Only the bucket's own writer may delete objects (D-095/D-118).
					own := r.DR.Writer.Email
					if probe.Probe.StepID == BackupHome {
						own = r.Home.Writer.Email
					}
					if (probe.Probe.Principal == own) != (probe.Expectation == backupAccessGranted) {
						t.Fatal("object deletion expectation is not exactly the class writer", probe.Probe.StepID, probe.Probe.Principal)
					}
					if fault == "other writer deletion granted" && probe.Probe.Principal != own && (probe.Probe.Principal == r.Home.Writer.Email || probe.Probe.Principal == r.DR.Writer.Email) {
						wire = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
					}
				}
				if fault == "unknown tag evaluation" && probe.Expectation == backupAccessDenied {
					wire = backupAccessWire("UNKNOWN_INFO", "GRANTED", "UNKNOWN_INFO")
				}
				if (fault == "unknown writer tag evaluation" || fault == "writer tag drift" || fault == "writer hidden deny" || fault == "writer SDK warning" || fault == "writer SDK unavailable") && probe.Expectation == backupAccessGranted && probe.Probe.Permission == "storage.objects.delete" {
					wire = backupAccessWire("UNKNOWN_INFO", "GRANTED", "UNKNOWN_INFO")
				}
				if (fault == "unknown allow membership" && probe.Expectation == backupAccessDenied) ||
					(fault == "unknown grant membership" && probe.Expectation == backupAccessGranted) ||
					(fault == "unknown no-grant membership" && probe.Expectation == backupAccessNoGrant) {
					wire = backupAccessWire("UNKNOWN_INFO", "UNKNOWN_INFO", "UNKNOWN_INFO")
				}
				row := backupAccessSDKRow(t, common, probe.Probe, wire)
				switch fault {
				case "unknown boundary":
					row.Response = strings.Replace(row.Response, "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO", 1)
				case "missing boundary":
					row.Response = strings.Replace(row.Response, `"boundary":"PAB_ACCESS_STATE_NOT_ENFORCED"`, `"boundary":""`, 1)
				case "wrong context":
					row.Response = strings.Replace(row.Response, `"name":`, `"name":"foreign","ignored":`, 1)
				}
				responses = append(responses, row)
				if probe.Probe.Permission == "storage.objects.delete" && (probe.Probe.ResourceType != "storage.googleapis.com/Object" || !strings.HasSuffix(probe.Probe.ResourceName, "/staging/ctrldb-permission-probe")) {
					t.Fatal("object context lost")
				}
			}
			python := installBackupAccessSDK(t, client, sdk, responses)
			installBackupDenyAccessSDK(t, python, r, responses)
			installBackupWriterAccessSDK(t, sdk, python, responses, fault)
			// Home and DR are read at once, so each bucket has its own answers.
			byParent := map[string][]string{}
			var parents []string
			for _, request := range []BackupDenyRequest{r.Home, r.DR} {
				target, err := backupTarget(request)
				if err != nil {
					t.Fatal(err)
				}
				parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
				data, err := json.Marshal([]map[string]string{{"parent": parent, "name": "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, "tagValue": request.TagValueID}})
				if err != nil {
					t.Fatal(err)
				}
				parents = append(parents, parent)
				for i := 0; i < 4; i++ {
					byParent[parent] = append(byParent[parent], string(data))
				}
			}
			if fault == "writer tag drift" {
				// The third read of the home bucket's bindings.
				byParent[parents[0]][2] = strings.ReplaceAll(byParent[parents[0]][2], r.Home.TagValueID, r.DR.TagValueID)
			}
			for _, parent := range parents {
				scriptParentResponseSequence(t, sdk, "resource-manager_tags_bindings_list", parent, byParent[parent]...)
			}
			got, err := client.ObserveBackupAccess(context.Background(), "operator@example.invalid", r)
			pass := fault == "none" || fault == "unknown tag evaluation" || fault == "unknown allow membership" || fault == "unknown writer tag evaluation" || fault == "only missing allow" || fault == "other writer deletion granted"
			if (err == nil) != pass {
				t.Fatal("connected enforcement mismatch", fault, err)
			}
			if !pass && (len(got.JSON()) != 0 || got.SHA256() != "") {
				t.Fatal("partial enforcement evidence exposed")
			}
			if pass {
				var evidence struct {
					Rows []struct {
						Probe           backupAccessProbe
						Decision        backupAccessDecision
						PolicyBoundDeny *backupPolicyBoundDeny
						WriterNoDeny    *backupWriterNoDeny
					}
				}
				if json.Unmarshal(got.JSON(), &evidence) != nil || len(evidence.Rows) != len(probes) {
					t.Fatal("matrix proof shape")
				}
				for i, row := range evidence.Rows {
					if row.Probe != probes[i] {
						t.Fatal("concurrent reads changed canonical matrix order", i)
					}
					writerProof := fault == "unknown writer tag evaluation" && row.Probe.Expectation == backupAccessGranted && row.Probe.Probe.Permission == "storage.objects.delete"
					if (row.WriterNoDeny != nil) != writerProof || writerProof && (row.WriterNoDeny.OtherConditionValue || row.Decision.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" || row.Decision.Allow != "ALLOW_ACCESS_STATE_GRANTED") {
						t.Fatal("writer proof missing, misplaced or relabeled")
					}
					if row.Probe.Expectation == backupAccessDenied {
						if row.PolicyBoundDeny == nil || row.PolicyBoundDeny.Source != "original-policy-and-regional-tag-v1" || !row.PolicyBoundDeny.ConditionValue || row.PolicyBoundDeny.Policy.Tags.SHA256 == "" {
							t.Fatal("original policy denial proof missing")
						}
						if row.Decision != (backupAccessDecision{}) {
							t.Fatal("policy proof fabricated a simulator decision")
						}
					} else if row.PolicyBoundDeny != nil {
						t.Fatal("policy proof became a grant")
					}
				}
				if !got.MatchesConfiguration(r, "operator@example.invalid", now) || got.ObservedAt() != now || got.ValidUntil() != now.Add(client.evidenceTTL) {
					t.Fatal("access evidence lost original request or validity window")
				}
				if got.MatchesConfiguration(r, "foreign@example.invalid", now) || got.MatchesConfiguration(r, "operator@example.invalid", got.ValidUntil()) {
					t.Fatal("foreign or expired access evidence accepted")
				}
				changed := r
				changed.DRBucket.Generation++
				if got.MatchesConfiguration(changed, "operator@example.invalid", now) {
					t.Fatal("replacement bucket accepted")
				}
			}
			commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(commands)
			for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
				if strings.Contains(text, verb) {
					t.Fatal("permission evaluation mutated cloud")
				}
			}
			// All 56 tuples remain represented, but the 38 positive universal
			// denials use original policy/tag evidence. Only 18 IAM probes reach
			// the Troubleshooter; identity snapshots are separate API reads.
			reads := 18
			if fault == "unknown writer tag evaluation" {
				reads += 2
			}
			if pass && (strings.Count(text, "sdk-context") != reads || strings.Contains(text, "policy-intelligence troubleshoot-policy") || got.SHA256() != backupHash(got.JSON())) {
				t.Fatal("incomplete matrix", strings.Count(text, "sdk-context"), strings.Contains(text, "policy-intelligence troubleshoot-policy"), got.SHA256() != backupHash(got.JSON()))
			}
		})
	}
}

func TestBackupAccessDistinctDestructiveIdentityAndWriterAlias(t *testing.T) {
	home, hb, _ := backupBucketFixture(t, BackupHome)
	dr, db, _ := backupBucketFixture(t, BackupDR)
	dr.PolicyID = "ctrldb-example-dr"
	dr.Writer.UniqueID = "223456789012345678901"
	var manifest map[string]any
	if err := json.Unmarshal(home.Configuration.Manifest().JSON(), &manifest); err != nil {
		t.Fatal(err)
	}
	identity := manifest["spec"].(map[string]any)["gcp"].(map[string]any)["identity"].(map[string]any)
	for _, alias := range []bool{false, true} {
		principal := "ctrldb-destroyer@example-project.iam.gserviceaccount.com"
		if alias {
			principal = home.Writer.Email
		}
		identity["destructiveIdentity"] = principal
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		document, err := config.DecodeManifest(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, err := config.ProvisioningConfigurationFromManifest(document)
		if err != nil {
			t.Fatal(err)
		}
		home.Configuration, dr.Configuration = c, c
		r := BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: hb, DRBucket: db, HomePolicyUID: "home-uid", DRPolicyUID: "dr-uid"}
		probes, err := backupAccessProbes("operator@example.invalid", r)
		if alias {
			if err == nil {
				t.Fatal("destructive identity aliases permanent writer")
			}
			continue
		}
		if err != nil || len(probes) != 66 {
			t.Fatal("distinct destructive identity missing", len(probes), err)
		}
	}
}
