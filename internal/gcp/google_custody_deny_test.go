// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleCustodyDenyPreservesDigestAndSafetyChecks(t *testing.T) {
	for _, fault := range []string{"none", "home replacement", "dr replacement", "home denied", "dr denied", "missing rules", "bucket replacement", "IAM drift", "tag class", "missing binding", "expired", "canceled", "missing custody"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if os.Mkdir(filepath.Join(sdk, "responses"), 0700) != nil {
				t.Fatal("setup")
			}
			// The custody check reads both buckets concurrently; the
			// fixture clock is advanced from inside a provider response.
			var clockMu sync.Mutex
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			c.clock = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
			home, hb, hw := backupBucketFixture(t, BackupHome)
			dr, db, dw := backupBucketFixture(t, BackupDR)
			home.ProjectNumber, dr.ProjectNumber = "123456789", "123456789"
			p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{configuration: home.Configuration, number: home.ProjectNumber, tagKey: home.TagKeyID, tagValues: map[string]string{BackupHome: home.TagValueID, BackupDR: dr.TagValueID}, buckets: map[string]control.BucketDescriptor{BackupHome: hb, BackupDR: db}, iam: map[string]string{BackupHome: "CAE=", BackupDR: "CAE="}, deny: map[string]string{BackupHome: "synthetic-home-policy", BackupDR: "synthetic-dr-policy"}}, identities: map[string]provisionedIdentityWire{"host-identity": {IAMServiceAccountObservation: home.Writer}, "transfer-identity": {IAMServiceAccountObservation: dr.Writer}}}
			session := &deploymentHostSession{access: &deploymentHostInstaller{p: p, inputs: provision.HostBootstrapInputs{Account: "operator@example.com", Project: "example-project", Zone: home.Configuration.Zone()}}}
			records := map[string]string{}
			bindings := map[string]any{}
			policyClass := map[string]string{}
			bucketPolicies := map[string]string{}
			for i, class := range []string{BackupHome, BackupDR} {
				desired, err := p.denyRequest(class, "")
				if err != nil {
					t.Fatal(err)
				}
				bucket, wire := hb, hw
				if i == 1 {
					bucket, wire = db, dw
				}
				wire["projectNumber"] = "123456789"
				bucketPolicies["/storage/v1/b/"+bucket.Identity.Name+"/iam"] = string(backupBucketJSON(t, backupIAMFixture(desired)))
				policy, err := RenderBackupDenyPolicy(desired)
				if err != nil {
					t.Fatal(err)
				}
				body := backupPolicyResponse(t, policy)
				body["uid"] = p.backup.deny[class]
				raw := string(backupBucketJSON(t, body))
				records["/v2/"+policy.Name()] = raw
				policyClass["/v2/"+policy.Name()] = class
				backupTagResponses(t, sdk, desired, "none")
				for _, pair := range []struct{ name, key string }{{desired.TagKeyID, "resource-manager_tags_keys_describe_"}, {desired.TagValueID, "resource-manager_tags_values_describe_"}} {
					raw, e := os.ReadFile(filepath.Join(sdk, "responses", pair.key+strings.ReplaceAll(pair.name, "/", "_")))
					if e != nil {
						t.Fatal(e)
					}
					records["/v3/"+pair.name] = string(raw)
				}
				parent := "//storage.googleapis.com/projects/_/buckets/" + bucket.Identity.Name
				rows := []map[string]string{{"name": "tagBindings/" + url.PathEscape(parent) + "/" + desired.TagValueID, "parent": parent, "tagValue": desired.TagValueID}}
				bindings[parent] = rows
			}
			// Faults apply only after the unfaulted baseline observation.
			armed := false
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			policyCalls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var handlerMu sync.Mutex
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				handlerMu.Lock()
				defer handlerMu.Unlock()
				if policy, ok := bucketPolicies[req.URL.Path]; ok && req.URL.Host == "storage.googleapis.com" && req.Method == "GET" {
					if armed && fault == "IAM drift" && req.URL.Path == "/storage/v1/b/"+hb.Identity.Name+"/iam" {
						policy = strings.Replace(policy, `"CAE="`, `"CAI="`, 1)
					}
					return inheritedRoleHTTPResponse(req, policy, 200), nil
				}
				if req.URL.Host == "storage.googleapis.com" {
					if req.Method != "GET" || req.URL.Query().Get("fields") != bucketMetadataFields() {
						t.Fatal("unbound bucket read")
					}
					switch req.URL.Path {
					case "/storage/v1/b/" + hb.Identity.Name:
						return inheritedRoleHTTPResponse(req, string(backupBucketJSON(t, hw)), 200), nil
					case "/storage/v1/b/" + db.Identity.Name:
						return inheritedRoleHTTPResponse(req, string(backupBucketJSON(t, dw)), 200), nil
					default:
						t.Fatal("foreign bucket")
					}
				}
				raw, ok := records[req.URL.Path]
				status := 200
				if !armed {
					if !ok && req.URL.Path == "/v3/tagBindings" {
						encoded, _ := json.Marshal(map[string]any{"tagBindings": bindings[req.URL.Query().Get("parent")]})
						raw, ok = string(encoded), true
					}
					if !ok {
						return base.RoundTrip(req)
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				}
				if req.URL.Host == "iam.googleapis.com" {
					policyCalls++
					class := policyClass[req.URL.Path]
					if !ok || req.Method != "GET" {
						t.Fatal("unbound custody policy read")
					}
					if fault == "home replacement" && class == BackupHome || fault == "dr replacement" && class == BackupDR {
						raw = strings.Replace(raw, p.backup.deny[class], "replacement-policy-uid", 1)
					}
					if fault == "home denied" && class == BackupHome || fault == "dr denied" && class == BackupDR {
						status = 403
					}
					if fault == "missing rules" {
						var w map[string]any
						_ = json.Unmarshal([]byte(raw), &w)
						delete(w, "rules")
						raw = string(backupBucketJSON(t, w))
					}
					if fault == "canceled" {
						cancel()
					}
				} else if req.URL.Path == "/v3/tagBindings" {
					parent := req.URL.Query().Get("parent")
					rows, found := bindings[parent]
					if !found {
						t.Fatal("unbound tag parent")
					}
					if fault == "missing binding" {
						rows = []any{}
					}
					encoded, _ := json.Marshal(map[string]any{"tagBindings": rows})
					raw = string(encoded)
					ok = true
					if fault == "expired" && strings.Contains(parent, db.Identity.Name) {
						clockMu.Lock()
						now = now.Add(20 * time.Second)
						clockMu.Unlock()
					}
				} else if fault == "tag class" && req.URL.Path == "/v3/"+home.TagValueID {
					raw = strings.ReplaceAll(raw, BackupHome, BackupDR)
				}
				if !ok {
					return base.RoundTrip(req)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			before, err := session.observeCustody(context.Background())
			if err != nil || before.digest == "" || policyCalls != 0 {
				t.Fatal("unfaulted baseline rejected", err)
			}
			p.checks = dependencyChecks{}
			armed = true
			switch fault {
			case "bucket replacement":
				hw["generation"] = "1234567890123457"
			case "missing custody":
				delete(p.backup.deny, BackupDR)
			}
			got, err := session.observeCustody(ctx)
			if (err == nil) != (fault == "none") {
				t.Fatal("custody decision changed", fault, err)
			}
			if err != nil && got != (backupCustodyCheck{}) {
				t.Fatal("failed custody returned evidence")
			}
			if fault == "none" && (got != before || policyCalls != 2) {
				t.Fatal("custody digest or age changed", policyCalls)
			}
			if (fault == "bucket replacement" || fault == "IAM drift" || fault == "missing custody") && policyCalls != 0 {
				t.Fatal("policy read after prerequisite rejection")
			}
			if policyCalls > 2 {
				t.Fatal("policy retried")
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if strings.Contains(log, "iam policies get ") || strings.Contains(log, "storage buckets") || strings.Contains(log, "resource-manager tags") {
				t.Fatal("legacy policy fallback")
			}
			for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
				if strings.Contains(log, verb) {
					t.Fatal("custody mutated resources")
				}
			}
		})
	}
}
