// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleBackupReadbackPreservesCreationAndUIDChecks(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, fault := range []string{"none", "old creation", "future creation", "replacement", "writer replacement", "failed operation", "malformed body", "permission", "canceled", "eventual visibility"} {
			t.Run(class+"/"+fault, func(t *testing.T) {
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				c, _, sdk := googleSnapshotClientFixture(t, r)
				now := time.Now().UTC()
				c.clock = func() time.Time { return now }
				desired := backupDenyFixture(t, class)
				desired.ProjectNumber = "123456789"
				writerKind, kind := "host-identity", "backup-deny"
				if class == BackupDR {
					writerKind, kind = "transfer-identity", "dr-backup-deny"
				}
				p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{configuration: desired.Configuration, number: desired.ProjectNumber, tagKey: desired.TagKeyID, tagValues: map[string]string{class: desired.TagValueID}, deny: map[string]string{}}, identities: map[string]provisionedIdentityWire{writerKind: {IAMServiceAccountObservation: desired.Writer}}}
				desired, err := p.denyRequest(class, desired.PolicyID)
				if err != nil {
					t.Fatal(err)
				}
				policy, err := RenderBackupDenyPolicy(desired)
				if err != nil {
					t.Fatal(err)
				}
				writer := desired.Writer
				if fault == "writer replacement" {
					writer.UniqueID = "223456789012345678901"
				}
				encoded, _ := json.Marshal(writer)
				scriptResponse(t, sdk, "iam_service-accounts_describe_"+desired.Writer.Email, string(encoded), 0)
				scriptResponse(t, sdk, "iam_service-accounts_keys_list", "[]", 0)
				target, err := backupTarget(desired)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				base := r.base
				policyCalls := 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					var response any
					status := 200
					switch {
					case req.URL.Host == "iam.googleapis.com":
						policyCalls++
						if req.Method != "GET" || req.URL.Path != "/v2/"+policy.Name() {
							t.Fatal("wrong policy dispatch")
						}
						wire := backupPolicyResponse(t, policy)
						created := now.Add(-time.Minute)
						if fault == "old creation" {
							created = now.Add(-10 * time.Minute)
						}
						if fault == "future creation" {
							created = now.Add(6 * time.Minute)
						}
						wire["createTime"], wire["updateTime"] = created.Format(time.RFC3339Nano), created.Format(time.RFC3339Nano)
						if fault == "replacement" && policyCalls > 1 {
							wire["uid"] = "replacement-policy-uid"
						}
						if fault == "permission" {
							status = 403
							cancel()
						}
						if fault == "eventual visibility" && policyCalls == 1 {
							status = 404
						}
						response = wire
					case strings.HasPrefix(req.URL.Path, "/v3/tagKeys/"):
						response = map[string]string{"name": desired.TagKeyID, "parent": "projects/" + desired.ProjectNumber, "shortName": target.key, "namespacedName": "example-project/" + target.key, "etag": "a1", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
					case strings.HasPrefix(req.URL.Path, "/v3/tagValues/"):
						response = map[string]string{"name": desired.TagValueID, "parent": desired.TagKeyID, "shortName": class, "namespacedName": "example-project/" + target.key + "/" + class, "etag": "b1", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
					case req.URL.Path == "/v3/tagBindings":
						parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
						response = map[string]any{"tagBindings": []map[string]string{{"name": "tagBindings/" + url.PathEscape(parent) + "/" + desired.TagValueID, "parent": parent, "tagValue": desired.TagValueID}}}
					default:
						return base.RoundTrip(req)
					}
					raw, _ := json.Marshal(response)
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
				})
				body, _ := json.Marshal(provision.BackupDenyBody{PolicyID: desired.PolicyID})
				if fault == "malformed body" {
					body = []byte(`[]`)
				}
				response := []byte(`{"done":false}`)
				if fault == "failed operation" {
					response = []byte(`{"done":true,"error":{"code":7}}`)
				}
				if fault == "canceled" {
					cancel()
				}
				got, err := p.verifyBackupTarget(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: desired.ProjectNumber}, provision.ResourceCreationRequest{ResourceID: kind, Body: body}, class, response, now.Add(-2*time.Minute), now)
				success := fault == "none" || fault == "eventual visibility"
				if (err == nil) != success {
					t.Fatal("readback result changed", fault, err)
				}
				if !success && (len(got) != 0 || p.backup.deny[class] != "") {
					t.Fatal("unverified UID escaped")
				}
				if success {
					var observation BackupDenyObservation
					if json.Unmarshal(got, &observation) != nil || observation.UID != "synthetic-policy-uid" || p.backup.deny[class] != observation.UID || observation.PolicySHA256 != policy.PolicySHA256() || observation.Tags.SHA256 == "" {
						t.Fatal("original evidence changed")
					}
					want := 2
					if fault == "eventual visibility" {
						want = 3
					}
					if policyCalls != want {
						t.Fatal("read retry count changed", policyCalls, want)
					}
				}
				if (fault == "failed operation" || fault == "malformed body" || fault == "canceled") && policyCalls != 0 {
					t.Fatal("rejected operation read policy")
				}
				log := strings.Join(commandLog(t, sdk), "\n")
				for _, verb := range []string{"iam policies get ", " create ", " update ", " delete ", " set-iam-policy ", "sdk-identity"} {
					if strings.Contains(log, verb) {
						t.Fatal("readback used legacy API or mutated", verb)
					}
				}
			})
		}
	}
}
