// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func backupConfigurationFixture(t *testing.T, sdk string) BackupConfigurationRequest {
	t.Helper()
	home, hb, hw := backupBucketFixture(t, BackupHome)
	dr, db, dw := backupBucketFixture(t, BackupDR)
	home.ProjectNumber, dr.ProjectNumber = "123456789", "123456789"
	hw["projectNumber"], dw["projectNumber"] = home.ProjectNumber, dr.ProjectNumber
	dr.PolicyID = "ctrldb-example-dr"
	dr.Writer.UniqueID = "223456789012345678901"
	r := BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: hb, DRBucket: db, HomePolicyUID: "synthetic-home-policy", DRPolicyUID: "synthetic-dr-policy"}
	for i, request := range []BackupDenyRequest{home, dr} {
		bucket, wire, uid := hb, hw, r.HomePolicyUID
		if i == 1 {
			bucket, wire, uid = db, dw, r.DRPolicyUID
		}
		scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+bucket.Identity.Name, string(backupBucketJSON(t, wire)), 0)
		scriptResponse(t, sdk, "storage_buckets_get-iam-policy_gs:__"+bucket.Identity.Name, string(backupBucketJSON(t, backupIAMFixture(request))), 0)
		writer, err := json.Marshal(request.Writer)
		if err != nil {
			t.Fatal(err)
		}
		scriptResponse(t, sdk, "iam_service-accounts_describe_"+request.Writer.Email, string(writer), 0)
		policy, err := RenderBackupDenyPolicy(request)
		if err != nil {
			t.Fatal(err)
		}
		body := backupPolicyResponse(t, policy)
		body["uid"] = uid
		scriptResponse(t, sdk, "iam_policies_get_"+request.PolicyID, string(backupBucketJSON(t, body)), 0)
		backupTagResponses(t, sdk, request, "none")
	}
	scriptResponse(t, sdk, "iam_service-accounts_keys_list", "[]", 0)
	// Home and DR are read at once, so each bucket has its own answers.
	for _, request := range []BackupDenyRequest{home, dr} {
		target, err := backupTarget(request)
		if err != nil {
			t.Fatal(err)
		}
		parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
		data, err := json.Marshal([]map[string]string{{"parent": parent, "name": "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, "tagValue": request.TagValueID}})
		if err != nil {
			t.Fatal(err)
		}
		scriptParentResponseSequence(t, sdk, "resource-manager_tags_bindings_list", parent, string(data), string(data))
	}
	scriptResponse(t, sdk, "projects_get-ancestors_example-project", `[{"id":"example-project","type":"project"}]`, 0)
	scriptResponse(t, sdk, "projects_get-iam-policy_example-project", backupAuditComplete, 0)
	return r
}

func TestBackupConfigurationCombinesOriginalHomeAndDR(t *testing.T) {
	for _, fault := range []string{"none", "home IAM changed between rounds", "DR writer replaced", "audit missing", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			r := backupConfigurationFixture(t, sdk)
			switch fault {
			case "home IAM changed between rounds":
				policy := backupIAMFixture(r.Home)
				first := string(backupBucketJSON(t, policy))
				policy["etag"] = "changed-etag"
				scriptResponseSequence(t, sdk, "storage_buckets_get-iam-policy_gs:__"+r.HomeBucket.Identity.Name, first, string(backupBucketJSON(t, policy)))
			case "DR writer replaced":
				original, err := json.Marshal(r.DR.Writer)
				if err != nil {
					t.Fatal(err)
				}
				replacement := r.DR.Writer
				replacement.UniqueID = "323456789012345678901"
				changed, err := json.Marshal(replacement)
				if err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "iam_service-accounts_describe_"+r.DR.Writer.Email, string(original), string(changed))
			case "audit missing":
				scriptResponse(t, sdk, "projects_get-iam-policy_example-project", backupAuditEmpty, 0)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			got, err := client.ObserveBackupConfiguration(ctx, "operator@example.invalid", r)
			if (err == nil) != (fault == "none") {
				t.Fatal("configuration mismatch", fault, err)
			}
			if fault != "none" && (len(got.JSON()) != 0 || got.SHA256() != "" || !got.ObservedAt().IsZero()) {
				t.Fatal("partial discovery returned evidence")
			}
			if fault == "none" {
				if got.SHA256() != backupHash(got.JSON()) || got.ObservedAt() != now {
					t.Fatal("evidence binding missing")
				}
				var snapshot backupConfigurationSnapshot
				if json.Unmarshal(got.JSON(), &snapshot) != nil {
					t.Fatal("invalid evidence")
				}
				if snapshot.Home.Bucket.Original != r.HomeBucket || snapshot.DR.Bucket.Original != r.DRBucket || snapshot.AuditSHA256 == "" || snapshot.Home.Deny.Tags.SHA256 == "" || snapshot.DR.Deny.Tags.SHA256 == "" {
					t.Fatal("incomplete combined observation")
				}
				copied := got.JSON()
				copied[0] = '!'
				if bytes.Equal(copied, got.JSON()) {
					t.Fatal("mutable evidence exposed")
				}
			}
			commands, readErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "cancelled" {
				if !os.IsNotExist(readErr) {
					t.Fatal("cancelled request ran provider command")
				}
				return
			}
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
				if strings.Contains(string(commands), verb) {
					t.Fatal("observer mutated provider")
				}
			}
			if fault == "none" && strings.Count(string(commands), "iam policies get ") != 4 {
				t.Fatal("both policies not revalidated")
			}
		})
	}
}

func TestBackupConfigurationRejectsAliasedResources(t *testing.T) {
	home, hb, _ := backupBucketFixture(t, BackupHome)
	dr, db, _ := backupBucketFixture(t, BackupDR)
	dr.PolicyID = "ctrldb-example-dr"
	dr.Writer.UniqueID = "223456789012345678901"
	original := BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: hb, DRBucket: db, HomePolicyUID: "home-uid", DRPolicyUID: "dr-uid"}
	if err := validateBackupConfiguration(original); err != nil {
		t.Fatal("invalid baseline", err)
	}
	for _, fault := range []string{"writer", "policy", "uid", "value", "key", "class", "project"} {
		r := original
		switch fault {
		case "writer":
			r.DR.Writer.UniqueID = r.Home.Writer.UniqueID
		case "policy":
			r.DR.PolicyID = r.Home.PolicyID
		case "uid":
			r.DRPolicyUID = r.HomePolicyUID
		case "value":
			r.DR.TagValueID = r.Home.TagValueID
		case "key":
			r.DR.TagKeyID = "tagKeys/999"
		case "class":
			r.DR.Class = BackupHome
		case "project":
			r.DR.ProjectNumber = "999"
		}
		if validateBackupConfiguration(r) == nil {
			t.Fatal("aliased protection accepted", fault)
		}
	}
}
