// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func backupDenyFixture(t *testing.T, class string) BackupDenyRequest {
	t.Helper()
	c := provisioningReadRequest(t).Configuration
	// General schema examples allow shorter DR history; permanent protection
	// requires 60 days. Start rejection tests from a genuinely supported input.
	c = backupDenyManifest(t, c, func(p map[string]any) {
		p["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 60
	})
	email := c.HostServiceAccount()
	if class == BackupDR {
		email = "ctrldb-transfer@example-project.iam.gserviceaccount.com"
	}
	r := BackupDenyRequest{Configuration: c, Class: class, ProjectNumber: "123456789012", PolicyID: "ctrldb-example-backup", TagKeyID: "tagKeys/123456789012", TagValueID: "tagValues/123456789013", Writer: IAMServiceAccountObservation{Email: email, Name: "projects/" + c.Project() + "/serviceAccounts/" + email, ProjectID: c.Project(), UniqueID: "123456789012345678901", Etag: "fictional-etag"}}
	if class == BackupDR {
		r.TagValueID = "tagValues/123456789014"
	}
	if _, err := RenderBackupDenyPolicy(r); err != nil {
		t.Fatal("invalid supported deny fixture", err)
	}
	return r
}
func backupDenyManifest(t *testing.T, c config.ProvisioningConfiguration, edit func(map[string]any)) config.ProvisioningConfiguration {
	t.Helper()
	var wire map[string]any
	if err := json.Unmarshal(c.Manifest().JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	edit(wire["spec"].(map[string]any)["pbm"].(map[string]any))
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
func TestBackupDenyProtectsObjectsFromEveryPrincipalIncludingWriters(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		t.Run(class, func(t *testing.T) {
			r := backupDenyFixture(t, class)
			p, err := RenderBackupDenyPolicy(r)
			if err != nil {
				t.Fatal(err)
			}
			var body backupPolicyBody
			if err = json.Unmarshal(p.JSON(), &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Rules) != 2 {
				t.Fatal("wrong rule count")
			}
			seen := map[string]bool{}
			for _, rule := range body.Rules {
				d := rule.DenyRule
				if len(d.DeniedPrincipals) != 1 || d.DeniedPrincipals[0] != "principalSet://goog/public:all" || len(d.ExceptionPermissions) != 0 {
					t.Fatal("deny scope weakened")
				}
				if d.DenialCondition.Expression != "resource.matchTagId('"+r.TagKeyID+"', '"+r.TagValueID+"')" {
					t.Fatal("tag incarnation lost")
				}
				for _, permission := range d.DeniedPermissions {
					seen[permission] = true
					// Only the class writer may delete objects (D-095/D-118); nobody
					// is excepted from bucket deletion or administration.
					want := 0
					if permission == "storage.googleapis.com/objects.delete" {
						want = 1
						if len(d.ExceptionPrincipals) != 1 || d.ExceptionPrincipals[0] != "principal://iam.googleapis.com/projects/-/serviceAccounts/"+r.Writer.Email {
							t.Fatal("object deletion exception is not exactly the class writer", d.ExceptionPrincipals)
						}
					}
					if len(d.ExceptionPrincipals) != want {
						t.Fatal("principal can delete objects or administer bucket")
					}
				}
			}
			for _, permission := range []string{"objects.delete", "buckets.delete", "buckets.update", "buckets.setIamPolicy", "buckets.deleteTagBinding"} {
				if !seen["storage.googleapis.com/"+permission] {
					t.Fatal("missing deny", permission)
				}
			}
			copy := p.JSON()
			copy[0] = '!'
			if bytes.Equal(copy, p.JSON()) {
				t.Fatal("mutable template")
			}
			next, err := RenderBackupDenyPolicy(r)
			if err != nil || !bytes.Equal(next.JSON(), p.JSON()) || next.BindingSHA256() != p.BindingSHA256() {
				t.Fatal("nondeterministic policy")
			}
			r.Writer.UniqueID = "223456789012345678901"
			next, err = RenderBackupDenyPolicy(r)
			if err != nil || next.BindingSHA256() == p.BindingSHA256() || next.PolicySHA256() != p.PolicySHA256() {
				t.Fatal("SA replacement did not change approval binding")
			}
			r.Configuration = backupDenyManifest(t, r.Configuration, func(p map[string]any) { p["prefix"] = "changed-prefix" })
			changed, err := RenderBackupDenyPolicy(r)
			if err != nil || changed.BindingSHA256() == next.BindingSHA256() || changed.PolicySHA256() != next.PolicySHA256() {
				t.Fatal("manifest drift requires policy rewrite or retained approval")
			}
		})
	}
}

func TestBackupDenyRejectsUnsupportedIdentityAndProtection(t *testing.T) {
	for _, fault := range []string{"zero", "class", "project number", "policy ID", "key", "value", "foreign writer", "disabled writer", "writer ID", "etag", "short DR retention"} {
		t.Run(fault, func(t *testing.T) {
			r := backupDenyFixture(t, BackupHome)
			switch fault {
			case "zero":
				r.Configuration = config.ProvisioningConfiguration{}
			case "class":
				r.Class = "disposable"
			case "project number":
				r.ProjectNumber = "example-project"
			case "policy ID":
				r.PolicyID = "../foreign"
			case "key":
				r.TagKeyID = "tagKeys/1') || true || ('"
			case "value":
				r.TagValueID = "tagKeys/123456789014"
			case "foreign writer":
				r.Writer.Email = "foreign@example-project.iam.gserviceaccount.com"
			case "disabled writer":
				r.Writer.Disabled = true
			case "writer ID":
				r.Writer.UniqueID = ""
			case "etag":
				r.Writer.Etag = ""
			case "short DR retention":
				r.Configuration = backupDenyManifest(t, r.Configuration, func(p map[string]any) {
					p["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 30
				})
			}
			got, err := RenderBackupDenyPolicy(r)
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsupported protection accepted")
			}
		})
	}
}

func backupPolicyResponse(t *testing.T, p BackupDenyPolicy) map[string]any {
	t.Helper()
	var wire map[string]any
	if err := json.Unmarshal(p.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire["name"], wire["uid"], wire["kind"], wire["etag"] = p.Name(), "synthetic-policy-uid", "DenyPolicy", "fictional-etag"
	wire["createTime"], wire["updateTime"] = "2026-09-18T00:00:00Z", "2026-09-18T00:00:01Z"
	return wire
}
func TestActiveBackupDenyComparisonIsExactAndNeverRepairs(t *testing.T) {
	p, err := RenderBackupDenyPolicy(backupDenyFixture(t, BackupDR))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	for _, fault := range []string{"none", "reordered", "name", "uid", "kind", "etag", "deleted", "future", "missing time", "rule", "permission", "condition", "admin exception", "foreign writer exception", "missing writer exception", "duplicate principal", "unknown", "wrong case", "duplicate key", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			w := backupPolicyResponse(t, p)
			rules := w["rules"].([]any)
			rule := rules[0].(map[string]any)["denyRule"].(map[string]any)
			switch fault {
			case "reordered":
				rules[0], rules[1] = rules[1], rules[0]
				permissions := rule["deniedPermissions"].([]any)
				for i, j := 0, len(permissions)-1; i < j; i, j = i+1, j-1 {
					permissions[i], permissions[j] = permissions[j], permissions[i]
				}
			case "name":
				w["name"] = strings.Replace(p.Name(), "123456789012", "223456789012", 1)
			case "uid":
				w["uid"] = "replacement-policy-uid"
			case "kind":
				w["kind"] = "AllowPolicy"
			case "etag":
				delete(w, "etag")
			case "deleted":
				w["deleteTime"] = "2026-09-18T00:00:02Z"
			case "future":
				w["updateTime"] = "2026-09-19T00:00:00Z"
			case "missing time":
				delete(w, "createTime")
			case "rule":
				w["rules"] = rules[:1]
			case "permission":
				rule["deniedPermissions"] = []any{"storage.googleapis.com/buckets.*"}
			case "condition":
				rule["denialCondition"].(map[string]any)["expression"] = "false"
			case "admin exception":
				rule["exceptionPrincipals"] = []any{"principal://goog/subject/owner@example.invalid"}
			case "foreign writer exception", "missing writer exception":
				for _, value := range rules {
					candidate := value.(map[string]any)["denyRule"].(map[string]any)
					for _, permission := range candidate["deniedPermissions"].([]any) {
						if permission == "storage.googleapis.com/objects.delete" {
							candidate["exceptionPrincipals"] = []any{"principal://iam.googleapis.com/projects/-/serviceAccounts/ctrldb-other@example-project.iam.gserviceaccount.com"}
							if fault == "missing writer exception" {
								delete(candidate, "exceptionPrincipals")
							}
						}
					}
				}
			case "duplicate principal":
				rule["deniedPrincipals"] = []any{"principalSet://goog/public:all", "principalSet://goog/public:all"}
			case "unknown":
				w["unknown"] = true
			case "wrong case":
				w["Rules"] = w["rules"]
				delete(w, "rules")
			}
			raw, err := json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate key" {
				raw = append([]byte(`{"uid":"foreign",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := p.Compare(raw, "synthetic-policy-uid", now)
			matches := fault == "none" || fault == "reordered"
			if (err == nil) != matches {
				t.Fatal("comparison mismatch", fault, err)
			}
			if matches {
				if got.Name != p.Name() || got.PolicySHA256 != p.PolicySHA256() || got.BindingSHA256 != p.BindingSHA256() || got.ObservedAt != now {
					t.Fatal("policy observation lost binding")
				}
			} else if got != (BackupDenyObservation{}) {
				t.Fatal("drift returned matching evidence")
			}
		})
	}
}
