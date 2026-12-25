// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupTransferConnectedObservation(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "job drift", "storage drift", "permission denied", "cancelled", "expired", "scheduler valid", "scheduler drift", "scheduler permission", "scheduler unavailable", "scheduler role drift", "scheduler delegation drift", "scheduler delegation denied", "scheduler grant drift", "scheduler grant missing", "scheduler token denied", "scheduler unexpected create", "scheduler unexpected delete", "scheduler boundary unknown", "scheduler boundary missing", "scheduler boundary drift", "scheduler tuple mismatch"} {
		t.Run(fault, func(t *testing.T) {
			// This suite checks provider evidence; allow loaded-host fixture startup.
			// Dedicated process and expired-evidence tests retain their short deadlines.
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			// Paired observations must remain independent with provider reuse enabled.
			client.reuseIdentities()
			client.evidenceTTL = 5 * time.Minute
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			created := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
			now := created.Add(time.Minute)
			client.clock = func() time.Time { return now }
			r := backupConfigurationFixture(t, sdk)
			// Home and DR are read at once, so each bucket has its own answers.
			byParent := map[string][]string{}
			var parents []string
			for _, request := range []BackupDenyRequest{r.Home, r.DR} {
				target, err := backupTarget(request)
				if err != nil {
					t.Fatal(err)
				}
				parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
				raw, err := json.Marshal([]map[string]string{{"parent": parent, "name": "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, "tagValue": request.TagValueID}})
				if err != nil {
					t.Fatal(err)
				}
				parents = append(parents, parent)
				for i := 0; i < 4; i++ {
					byParent[parent] = append(byParent[parent], string(raw))
				}
			}
			for _, parent := range parents {
				scriptParentResponseSequence(t, sdk, "resource-manager_tags_bindings_list", parent, byParent[parent]...)
			}
			plan, err := RenderBackupTransfer(r, "ctrldb-example")
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if json.Unmarshal(plan.JobJSON(), &wire) != nil {
				t.Fatal("fixture")
			}
			wire["creationTime"], wire["lastModificationTime"] = created.Format(time.RFC3339Nano), created.Add(time.Second).Format(time.RFC3339Nano)
			first := string(backupBucketJSON(t, wire))
			second := first
			switch fault {
			case "replacement":
				wire["creationTime"] = created.Add(time.Second).Format(time.RFC3339Nano)
				second = string(backupBucketJSON(t, wire))
			case "job drift":
				wire["latestOperationName"] = "transferOperations/synthetic-operation"
				second = string(backupBucketJSON(t, wire))
			case "storage drift":
				policy := backupIAMFixture(r.Home)
				a := string(backupBucketJSON(t, policy))
				policy["etag"] = "CAI="
				b := string(backupBucketJSON(t, policy))
				scriptResponseSequence(t, sdk, "storage_buckets_get-iam-policy_gs:__"+r.HomeBucket.Identity.Name, a, a, b, b)
			case "expired":
				client.evidenceTTL = time.Nanosecond
			}
			key := "transfer_jobs_describe_transferJobs_ctrldb-example"
			scriptResponseSequence(t, sdk, key, first, second)
			if fault == "permission denied" {
				scriptResponse(t, sdk, key+".1", "", 1)
			}

			withScheduler := strings.HasPrefix(fault, "scheduler ")
			if withScheduler {
				probes, e := backupReplicationProbes(r, "operator@example.invalid", true)
				if e != nil {
					t.Fatal(e)
				}
				decisions := map[string][]string{}
				for round := 0; round < 2; round++ {
					for _, probe := range probes {
						value := backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
						if probe.Expected == backupAccessNoGrant {
							value = backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
						}
						if fault == "scheduler token denied" && probe.Permission == "iam.serviceAccounts.getAccessToken" {
							value = backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
						}
						if (fault == "scheduler unexpected create" && probe.Permission == "storagetransfer.jobs.create") || (fault == "scheduler unexpected delete" && probe.Permission == "storagetransfer.jobs.delete") {
							value = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
						}
						target := sdkReplicationIAMTarget{"operator@example.invalid", r.Home.Configuration.Project(), probe.Principal, probe.Permission, probe.Resource}
						key, _ := json.Marshal(target)
						boundary := "PAB_ACCESS_STATE_NOT_ENFORCED"
						if fault == "scheduler boundary unknown" {
							boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
						}
						if fault == "scheduler boundary missing" {
							boundary = ""
						}
						if fault == "scheduler boundary drift" && round == 1 {
							boundary = "PAB_ACCESS_STATE_ALLOWED"
						}
						value = replicationIAMFixture(t, target, value, boundary)
						if fault == "scheduler tuple mismatch" {
							value = strings.Replace(value, probe.Principal, "foreign@example.invalid", 1)
						}
						decisions[string(key)] = append(decisions[string(key)], value)
					}
				}
				installReplicationIAMSDK(t, client, sdk, decisions)
				grant := map[string]any{"version": 1, "etag": "run-policy-etag", "bindings": []map[string]any{{"role": "projects/example-project/roles/ctrldbTransferRunner", "members": []string{"serviceAccount:" + r.DR.Writer.Email}}}}
				ga := string(backupBucketJSON(t, grant))
				gb := ga
				if fault == "scheduler grant drift" {
					grant["etag"] = "changed-etag"
					gb = string(backupBucketJSON(t, grant))
				}
				if fault == "scheduler grant missing" {
					grant["bindings"] = []any{}
					gb = string(backupBucketJSON(t, grant))
				}
				scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", backupAuditComplete, backupAuditComplete, ga, gb, backupAuditComplete, backupAuditComplete)
				delegation, e := TransferDelegationJSON(r, "operator@example.invalid")
				if e != nil {
					t.Fatal(e)
				}
				var policy map[string]any
				if json.Unmarshal(delegation, &policy) != nil {
					t.Fatal("delegation fixture")
				}
				policy["etag"] = "delegation-etag"
				da := string(backupBucketJSON(t, policy))
				db := da
				if fault == "scheduler delegation drift" {
					policy["etag"] = "changed-etag"
					db = string(backupBucketJSON(t, policy))
				}
				dk := "iam_service-accounts_get-iam-policy_" + r.DR.Writer.UniqueID
				scriptResponseSequence(t, sdk, dk, da, db)
				if fault == "scheduler delegation denied" {
					scriptResponse(t, sdk, dk+".1", "", 1)
				}
				var role map[string]any
				if json.Unmarshal(plan.RunRoleJSON(), &role) != nil {
					t.Fatal("role fixture")
				}
				role["name"], role["etag"] = "projects/example-project/roles/ctrldbTransferRunner", "reviewed-etag"
				ra := string(backupBucketJSON(t, role))
				rb := ra
				if fault == "scheduler role drift" {
					role["etag"] = "changed-etag"
					rb = string(backupBucketJSON(t, role))
				}
				scriptResponseSequence(t, sdk, "iam_roles_describe_ctrldbTransferRunner", ra, rb)
				locations := `[{"locationId":"` + r.Home.Configuration.Region() + `"}]`
				if fault == "scheduler unavailable" {
					locations = `[]`
				}
				scriptResponse(t, sdk, "scheduler_locations_list", locations, 0)
				var schedule map[string]any
				if json.Unmarshal(plan.SchedulerJSON(), &schedule) != nil {
					t.Fatal("scheduler fixture")
				}
				schedule["state"], schedule["userUpdateTime"] = "PAUSED", created.Format(time.RFC3339Nano)
				a := string(backupBucketJSON(t, schedule))
				b := a
				if fault == "scheduler drift" {
					schedule["state"] = "ENABLED"
					b = string(backupBucketJSON(t, schedule))
				}
				scriptResponseSequence(t, sdk, "scheduler_jobs_describe_ctrldb-example", a, b)
				if fault == "scheduler permission" {
					scriptResponse(t, sdk, "scheduler_jobs_describe_ctrldb-example.1", "", 1)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			var got BackupTransferObservation
			if withScheduler {
				got, err = client.ObserveBackupReplication(ctx, "operator@example.invalid", BackupReplicationRequest{Configuration: r, Name: "ctrldb-example", TransferCreatedAt: created, SchedulerUpdateTime: created, TransferStatus: "DISABLED", SchedulerState: "PAUSED", RunRoleID: "ctrldbTransferRunner", RunRoleEtag: "reviewed-etag", DelegationOperator: "operator@example.invalid", RunPolicyEtag: "run-policy-etag", RunGrantEnabled: true})
			} else {
				got, err = client.ObserveBackupTransfer(ctx, "operator@example.invalid", r, "ctrldb-example", created, "DISABLED")
			}
			valid := fault == "none" || fault == "scheduler valid"
			if (err == nil) != valid {
				commands, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
				lines := strings.Split(strings.TrimSpace(string(commands)), "\n")
				t.Fatalf("observation mismatch: %v; last commands: %s", err, strings.Join(lines[max(0, len(lines)-4):], "\n"))
			}
			if !valid && got != (BackupTransferObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.Job.BindingSHA256 != plan.BindingSHA256() || got.ConfigurationSHA256 == "" || got.ObservedAt != now || got.Job.ObservedAt != now) {
				t.Fatal("lost observation binding")
			}

			if fault == "scheduler valid" && (got.Scheduler.BindingSHA256 != plan.BindingSHA256() || got.Scheduler.State != "PAUSED" || got.Scheduler.ObservedAt != now || got.RunRole.BindingSHA256 != plan.BindingSHA256() || got.RunRole.Etag != "reviewed-etag" || got.RunRole.ObservedAt != now || got.Delegation.TransferUniqueID != r.DR.Writer.UniqueID || got.Delegation.Etag != "delegation-etag" || got.Delegation.ObservedAt != now || !got.RunGrant.Enabled || got.RunGrant.Etag != "run-policy-etag" || got.RunGrant.ObservedAt != now || got.AccessSHA256 == "") {
				t.Fatal("scheduler binding missing")
			}
			if fault == "none" && (got.Scheduler != (BackupSchedulerObservation{}) || got.RunRole != (BackupRunRoleObservation{}) || got.Delegation != (BackupDelegationObservation{}) || got.RunGrant != (BackupRunGrantObservation{}) || got.AccessSHA256 != "") {
				t.Fatal("transfer-only read claimed scheduler proof")
			}
			commands, readErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "cancelled" {
				if !os.IsNotExist(readErr) {
					t.Fatal("cancelled request ran provider")
				}
				return
			}
			if fault == "expired" && os.IsNotExist(readErr) {
				return
			}
			if readErr != nil {
				t.Fatal(readErr)
			}
			log := string(commands)
			if strings.Contains(log, "policy-intelligence troubleshoot-policy") {
				t.Fatal("legacy transport dispatched")
			}
			if fault == "scheduler valid" && strings.Count(log, "sdk-replication-iam") != 16 {
				t.Fatal("incomplete repeated permission matrix")
			}
			for _, verb := range []string{" create ", " update ", " delete ", " run ", " set-iam-policy "} {
				if strings.Contains(log, verb) {
					t.Fatal("observer mutated provider")
				}
			}
			if valid && strings.Count(log, "transfer jobs describe transferJobs/ctrldb-example") != 2 {
				t.Fatal("missing repeated job read")
			}
			if fault == "scheduler valid" && (strings.Count(log, "scheduler jobs describe ctrldb-example") != 2 || strings.Count(log, "scheduler locations list") != 2 || strings.Count(log, "iam roles describe ctrldbTransferRunner") != 2 || strings.Count(log, "iam service-accounts get-iam-policy "+r.DR.Writer.UniqueID) != 2) {
				t.Fatal("missing repeated scheduler read")
			}
			if fault == "scheduler unavailable" && strings.Contains(log, "scheduler jobs describe") {
				t.Fatal("unsupported region queried as a verified capability")
			}
			for _, line := range strings.Split(log, "\n") {
				if strings.Contains(line, "scheduler locations list") && (!strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project") || strings.Contains(line, "--limit") || strings.Contains(line, "--filter")) {
					t.Fatal("incomplete or unpinned capability discovery")
				}
				if strings.Contains(line, "scheduler jobs describe") && (!strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project") || !strings.Contains(line, "--location="+r.Home.Configuration.Region()) || !strings.Contains(line, "--format="+backupSchedulerProjection)) {
					t.Fatal("unpinned scheduler read", line)
				}
				if strings.Contains(line, "transfer jobs describe") && (!strings.Contains(line, "--account=operator@example.invalid") || !strings.Contains(line, "--project=example-project")) {
					t.Fatal("unpinned transfer read", line)
				}
			}
		})
	}
}
