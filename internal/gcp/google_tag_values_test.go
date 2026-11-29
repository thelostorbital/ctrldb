// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func tagValuesTestClient(t *testing.T, service http.RoundTripper) *ReadClient {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v3/tagValues" {
			return service.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	return &ReadClient{googleIdentity: r, commandTimeout: time.Second}
}

func TestGoogleTagValuesPagesAndProjection(t *testing.T) {
	for _, created := range []bool{false, true} {
		t.Run(map[bool]string{false: "absence", true: "created"}[created], func(t *testing.T) {
			target := googleTagValuesTarget{ancestryIdentity(), created, "tagKeys/6001"}
			calls := 0
			row := func(id, short string) string {
				suffix := ""
				if created {
					suffix = `,"createTime":"2026-01-01T00:00:00Z"`
				}
				return `{"name":"tagValues/` + id + `","shortName":"` + short + `"` + suffix + `}`
			}
			c := tagValuesTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				token := req.URL.Query().Get("pageToken")
				if calls > 2 || req.Method != "GET" || req.URL.Query().Get("fields") != target.projection() || req.URL.Query().Get("parent") != "tagKeys/6001" || req.URL.Query().Has("pageSize") || req.Header.Get("X-Goog-User-Project") != "example-project" || (calls == 1 && token != "") || (calls == 2 && token != "next+/=") {
					t.Fatal("unbound page")
				}
				raw := `{"tagValues":[` + row("7001", "first") + `],"nextPageToken":"next+/="}`
				if calls == 2 {
					raw = `{"tagValues":[` + row("7002", "second") + `]}`
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			}))
			raw, err := c.readBackupTagValues(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, target.parent(), created)
			if err != nil || calls != 2 || string(raw) != "["+row("7001", "first")+","+row("7002", "second")+"]" {
				t.Fatal("projection/pagination changed", err, string(raw))
			}
		})
	}
}

func TestGoogleTagValuesRejectsPartialAndUnknown(t *testing.T) {
	for _, fault := range []string{"null", "null collection", "duplicate envelope", "unknown envelope", "missing name", "missing short", "foreign kind", "unknown row", "missing time", "duplicate row", "duplicate short", "cycle", "second denied", "forbidden", "quota", "transient", "oversize", "canceled", "deadline", "principal", "project number", "parent"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			c := tagValuesTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 2 {
					t.Fatal("unexpected retry")
				}
				code := 200
				row := `{"name":"tagValues/7001","shortName":"first"}`
				raw := `{"tagValues":[` + row + `]}`
				switch fault {
				case "null":
					raw = `null`
				case "null collection":
					raw = `{"tagValues":null}`
				case "duplicate envelope":
					raw = `{"tagValues":[],"tagValues":[]}`
				case "unknown envelope":
					raw = `{"tagValues":[],"unknown":true}`
				case "missing name":
					raw = `{"tagValues":[{"shortName":"first"}]}`
				case "missing short":
					raw = `{"tagValues":[{"name":"tagValues/7001"}]}`
				case "foreign kind":
					raw = `{"tagValues":[{"name":"tagKeys/7001","shortName":"first"}]}`
				case "unknown row":
					raw = `{"tagValues":[{"name":"tagValues/7001","shortName":"first","unknown":true}]}`
				case "duplicate row", "duplicate short", "cycle", "second denied":
					raw = `{"tagValues":[` + row + `],"nextPageToken":"next"}`
					if calls == 2 {
						switch fault {
						case "duplicate row":
							raw = `{"tagValues":[` + row + `]}`
						case "duplicate short":
							raw = `{"tagValues":[{"name":"tagValues/7002","shortName":"first"}]}`
						case "cycle":
							raw = `{"nextPageToken":"next"}`
						case "second denied":
							code = 403
						}
					}
				case "forbidden":
					code = 403
				case "quota":
					code = 429
				case "transient":
					code = 503
				case "oversize":
					raw = strings.Repeat(" ", readStdoutLimit+1)
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if code != 200 {
					raw = `{"error":{"message":"sensitive data"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			parent := "tagKeys/6001"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := 1
			switch fault {
			case "canceled":
				cancel()
				want = 0
			case "deadline":
				c.commandTimeout = 50 * time.Millisecond
			case "principal":
				common.account = "foreign@example.com"
				want = 0
			case "project number":
				common.projectNumber = "987654321"
				want = 0
			case "parent":
				parent = "invalid/6001"
				want = 0
			case "duplicate row", "duplicate short", "cycle", "second denied":
				want = 2
			}
			raw, err := c.readBackupTagValues(ctx, common, parent, fault == "missing time")
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || calls != want {
				t.Fatal("unsafe inventory accepted", err, calls)
			}
		})
	}
}

func TestBackupTagValueCallersRefreshAndPreserveReceipt(t *testing.T) {
	var original string
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "google"}[native], func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			legacyTransport(c)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			created := now.Format(time.RFC3339Nano)
			short := `[{"name":"tagValues/7001","shortName":"wanted"}]`
			full := `[{"name":"tagValues/7001","shortName":"wanted","createTime":"` + created + `"}]`
			key := "resource-manager_tags_values_list"
			scriptProjected(t, sdk, key, backupTagListFormat, `[]`)
			scriptProjected(t, sdk, key, backupTagCreatedFormat, `[]`)
			scriptResponseSequence(t, sdk, key+"."+backupHash([]byte(backupTagListFormat)), `[]`, short)
			scriptResponseSequence(t, sdk, key+"."+backupHash([]byte(backupTagCreatedFormat)), `[]`, full)
			absenceCalls, createdCalls := 0, 0
			if native {
				n := tagValuesTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					rows := `[]`
					if strings.Contains(req.URL.Query().Get("fields"), "createTime") {
						createdCalls++
						if createdCalls > 1 {
							rows = full
						}
					} else {
						absenceCalls++
						if absenceCalls > 1 {
							rows = short
						}
					}
					return inheritedRoleHTTPResponse(req, `{"tagValues":`+rows+`}`, 200), nil
				}))
				c.googleIdentity = n.googleIdentity
			}
			c.reuseIdentities()
			p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{number: "123456789", tagKey: "tagKeys/6001", tagValues: map[string]string{}}}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if err := p.backupTagAbsent(context.Background(), common, "values", "tagKeys/6001", "wanted"); err != nil {
				t.Fatal(err)
			}
			if err := p.backupTagAbsent(context.Background(), common, "values", "tagKeys/6001", "wanted"); err == nil {
				t.Fatal("cached absence hid value")
			}
			body, _ := json.Marshal(provision.BackupTagBody{ShortName: "wanted"})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			raw, err := p.verifyBackupTarget(ctx, common, provision.ResourceCreationRequest{ResourceID: "backup-tag-home", Body: body}, "permanent-home", []byte(`{"done":true}`), now, now)
			if err != nil || p.backup.tagValues["permanent-home"] != "tagValues/7001" {
				t.Fatal("poll did not observe original value", err)
			}
			if !native {
				original = string(raw)
			} else if string(raw) != original || absenceCalls != 2 || createdCalls != 2 {
				t.Fatal("receipt/polling changed")
			}
			if native && strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "resource-manager tags values list") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTagValuesCapability(t *testing.T) {
	target := googleTagValuesTarget{ancestryIdentity(), false, "tagKeys/6001"}
	for _, fault := range []string{"method", "host", "path", "parent", "projection", "page size", "malformed query", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://cloudresourcemanager.googleapis.com/v3/tagValues", nil)
			q := req.URL.Query()
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			q.Set("parent", target.parent())
			q.Set("fields", target.projection())
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "path":
				req.URL.Path = "/v3/tagKeys"
			case "parent":
				q.Set("parent", "tagKeys/6002")
			case "projection":
				q.Set("fields", "tagValues(*)")
			case "page size":
				q.Set("pageSize", "300")
			case "conditional":
				req.Header.Set("If-None-Match", "stale")
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			}
			req.URL.RawQuery = q.Encode()
			if fault == "malformed query" {
				req.URL.RawQuery += "&%zz"
			}
			guard := googleTagValuesHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe dispatch"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleTagValuesInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit ADC required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	c := &ReadClient{googleIdentity: r, commandTimeout: 30 * time.Second}
	parent := os.Getenv("CTRLDB_TEST_GOOGLE_TAG_KEY")
	metadata, err := r.tagMetadata(ctx, googleTagMetadataTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, googleTagKey, parent})
	if err != nil {
		t.Fatal("scoped key metadata", err)
	}
	fields, err := backupTagFields(metadata, strings.ReplaceAll(googleTagKey.fields(), ",", " "))
	if err != nil || fields["name"] != parent || !strings.HasPrefix(fields["shortName"], "ctrldb") || (fields["parent"] != "projects/"+common.projectNumber && fields["parent"] != "projects/"+common.project) {
		t.Fatal("key scope drift")
	}
	for _, created := range []bool{false, true} {
		raw, err := c.readBackupTagValues(ctx, common, os.Getenv("CTRLDB_TEST_GOOGLE_TAG_KEY"), created)
		if err != nil {
			t.Fatal("scoped value list", err)
		}
		var rows []json.RawMessage
		if json.Unmarshal(raw, &rows) != nil || rows == nil {
			t.Fatal("invalid inventory")
		}
	}
}
