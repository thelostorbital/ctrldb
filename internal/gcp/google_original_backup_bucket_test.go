// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGoogleOriginalBackupBucket(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, fault := range []string{"none", "replacement", "project", "location", "unsafe retention", "alias", "absent", "denied", "quota", "unavailable", "canceled", "missing custody"} {
			t.Run(class+"/"+fault, func(t *testing.T) {
				c, sdk := testReadClient(t, "valid", 5*time.Second)
				legacyTransport(c)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
				c.clock = func() time.Time { return now }
				desired, bucket, wire := backupBucketFixture(t, class)
				desired.ProjectNumber, wire["projectNumber"] = "123456789", "123456789"
				writer := "host-identity"
				if class == BackupDR {
					writer = "transfer-identity"
				}
				p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{configuration: desired.Configuration, number: desired.ProjectNumber, tagKey: desired.TagKeyID, tagValues: map[string]string{class: desired.TagValueID}, buckets: map[string]control.BucketDescriptor{class: bucket}}, identities: map[string]provisionedIdentityWire{writer: {IAMServiceAccountObservation: desired.Writer}}}
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+bucket.Identity.Name, string(backupBucketJSON(t, wire)), 0)
				var expected []byte
				if fault == "none" {
					var err error
					expected, err = p.readOriginalBackupBucketUncached(context.Background(), common, class)
					if err != nil {
						t.Fatal("legacy observation", err)
					}
				}
				switch fault {
				case "replacement":
					wire["generation"] = "1234567890123457"
				case "project":
					wire["projectNumber"] = "987654321"
				case "location":
					wire["location"] = "EUROPE-WEST1"
				case "unsafe retention":
					wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "0"}
				case "alias":
					wire["Generation"] = wire["generation"]
					delete(wire, "generation")
				case "missing custody":
					delete(p.backup.buckets, class)
				}
				reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				base := reader.base
				calls := 0
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "storage.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+bucket.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields() {
						t.Fatal("unbound bucket read")
					}
					status := 200
					switch fault {
					case "absent":
						status = 404
					case "denied":
						status = 403
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					}
					return inheritedRoleHTTPResponse(req, string(backupBucketJSON(t, wire)), status), nil
				})
				c.googleIdentity = reader
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				before := len(commandLog(t, sdk))
				got, err := p.readOriginalBackupBucket(ctx, common, class)
				if fault == "none" {
					if err != nil || !bytes.Equal(got, expected) || calls != 1 {
						t.Fatal("canonical settings changed", err, calls)
					}
					got[0] = 'x'
					noteProviderMutation("monitoring")
					again, e := p.readOriginalBackupBucket(ctx, common, class)
					if e != nil || !bytes.Equal(again, expected) || calls != 1 {
						t.Fatal("valid observation not safely reused", e, calls)
					}
					for _, kind := range []string{"backup", "iam", "control", "transfer", "all"} {
						wire["generation"] = "1234567890123457"
						noteProviderMutation(kind)
						prior := calls
						bad, e := p.readOriginalBackupBucket(ctx, common, class)
						if e == nil || len(bad) != 0 || calls != prior+1 {
							t.Fatal("mutation reused stale custody", kind, e, calls)
						}
						wire["generation"] = "1234567890123456"
						recovered, e := p.readOriginalBackupBucket(ctx, common, class)
						if e != nil || !bytes.Equal(recovered, expected) || calls != prior+2 {
							t.Fatal("failed observation cached", kind, e, calls)
						}
					}
				} else {
					if err == nil || len(got) != 0 {
						t.Fatal("unsafe observation escaped", fault)
					}
					want := 1
					if fault == "canceled" || fault == "missing custody" {
						want = 0
					}
					if calls != want {
						t.Fatal("unexpected dispatch or replay", calls, want)
					}
				}
				if len(commandLog(t, sdk)) != before {
					t.Fatal("native metadata used legacy process")
				}
				if fault != "none" && len(p.checks.entries) != 0 {
					t.Fatal("rejected bucket retained in cache")
				}
				if strings.Contains(string(got), "1234567890123457") {
					t.Fatal("replacement identity escaped")
				}
			})
		}
	}
}
