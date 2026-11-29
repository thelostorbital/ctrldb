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

func tagKeysTestClient(t *testing.T, service http.RoundTripper) *ReadClient {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v3/tagKeys" {
			return service.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	return &ReadClient{googleIdentity: r, commandTimeout: time.Second}
}

func TestGoogleTagKeysPagesAndProjection(t *testing.T) {
	for _, created := range []bool{false, true} {
		t.Run(map[bool]string{false: "absence", true: "created"}[created], func(t *testing.T) {
			target := googleTagKeysTarget{ancestryIdentity(), created}
			calls := 0
			row := func(id, short string) string {
				suffix := ""
				if created {
					suffix = `,"createTime":"2026-01-01T00:00:00Z"`
				}
				return `{"name":"tagKeys/` + id + `","shortName":"` + short + `"` + suffix + `}`
			}
			c := tagKeysTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				token := req.URL.Query().Get("pageToken")
				if calls > 2 || req.Method != "GET" || req.URL.Query().Get("fields") != target.projection() || req.URL.Query().Get("parent") != "projects/123456789" || req.URL.Query().Has("pageSize") || req.Header.Get("X-Goog-User-Project") != "example-project" || (calls == 1 && token != "") || (calls == 2 && token != "next+/=") {
					t.Fatal("unbound page")
				}
				raw := `{"tagKeys":[` + row("7001", "first") + `],"nextPageToken":"next+/="}`
				if calls == 2 {
					raw = `{"tagKeys":[` + row("7002", "second") + `]}`
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			}))
			raw, err := c.readBackupTagKeys(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, target.parent(), created)
			if err != nil || calls != 2 || string(raw) != "["+row("7001", "first")+","+row("7002", "second")+"]" {
				t.Fatal("projection/pagination changed", err, string(raw))
			}
		})
	}
}

func TestGoogleTagKeysRejectsPartialAndUnknown(t *testing.T) {
	for _, fault := range []string{"null", "null collection", "duplicate envelope", "unknown envelope", "missing name", "missing short", "foreign kind", "unknown row", "missing time", "duplicate row", "duplicate short", "cycle", "second denied", "forbidden", "quota", "transient", "oversize", "canceled", "deadline", "principal", "project number", "parent"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			c := tagKeysTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 2 {
					t.Fatal("unexpected retry")
				}
				code := 200
				row := `{"name":"tagKeys/7001","shortName":"first"}`
				raw := `{"tagKeys":[` + row + `]}`
				switch fault {
				case "null":
					raw = `null`
				case "null collection":
					raw = `{"tagKeys":null}`
				case "duplicate envelope":
					raw = `{"tagKeys":[],"tagKeys":[]}`
				case "unknown envelope":
					raw = `{"tagKeys":[],"unknown":true}`
				case "missing name":
					raw = `{"tagKeys":[{"shortName":"first"}]}`
				case "missing short":
					raw = `{"tagKeys":[{"name":"tagKeys/7001"}]}`
				case "foreign kind":
					raw = `{"tagKeys":[{"name":"tagValues/7001","shortName":"first"}]}`
				case "unknown row":
					raw = `{"tagKeys":[{"name":"tagKeys/7001","shortName":"first","unknown":true}]}`
				case "duplicate row", "duplicate short", "cycle", "second denied":
					raw = `{"tagKeys":[` + row + `],"nextPageToken":"next"}`
					if calls == 2 {
						switch fault {
						case "duplicate row":
							raw = `{"tagKeys":[` + row + `]}`
						case "duplicate short":
							raw = `{"tagKeys":[{"name":"tagKeys/7002","shortName":"first"}]}`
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
			parent := "projects/123456789"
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
				parent = "projects/987654321"
				want = 0
			case "parent":
				parent = "projects/987654321"
				want = 0
			case "duplicate row", "duplicate short", "cycle", "second denied":
				want = 2
			}
			raw, err := c.readBackupTagKeys(ctx, common, parent, fault == "missing time")
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || calls != want {
				t.Fatal("unsafe inventory accepted", err, calls)
			}
		})
	}
}

func TestBackupTagKeyCallersRefreshAndPreserveReceipt(t *testing.T) {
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
			short := `[{"name":"tagKeys/7001","shortName":"wanted"}]`
			full := `[{"name":"tagKeys/7001","shortName":"wanted","createTime":"` + created + `"}]`
			key := "resource-manager_tags_keys_list"
			scriptProjected(t, sdk, key, backupTagListFormat, `[]`)
			scriptProjected(t, sdk, key, backupTagCreatedFormat, `[]`)
			scriptResponseSequence(t, sdk, key+"."+backupHash([]byte(backupTagListFormat)), `[]`, short)
			scriptResponseSequence(t, sdk, key+"."+backupHash([]byte(backupTagCreatedFormat)), `[]`, full)
			absenceCalls, createdCalls := 0, 0
			if native {
				n := tagKeysTestClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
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
					return inheritedRoleHTTPResponse(req, `{"tagKeys":`+rows+`}`, 200), nil
				}))
				c.googleIdentity = n.googleIdentity
			}
			c.reuseIdentities()
			p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, backup: &deploymentBackupStage{number: "123456789"}}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if err := p.backupTagAbsent(context.Background(), common, "keys", "projects/123456789", "wanted"); err != nil {
				t.Fatal(err)
			}
			if err := p.backupTagAbsent(context.Background(), common, "keys", "projects/123456789", "wanted"); err == nil {
				t.Fatal("cached absence hid key")
			}
			body, _ := json.Marshal(provision.BackupTagBody{ShortName: "wanted"})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			raw, err := p.verifyBackupTarget(ctx, common, provision.ResourceCreationRequest{ResourceID: "backup-tag-key", Body: body}, "", []byte(`{"done":true}`), now, now)
			if err != nil || p.backup.tagKey != "tagKeys/7001" {
				t.Fatal("poll did not observe original key", err)
			}
			if !native {
				original = string(raw)
			} else if string(raw) != original || absenceCalls != 2 || createdCalls != 2 {
				t.Fatal("receipt/polling changed")
			}
			if native && strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "resource-manager tags keys list") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTagKeysCapability(t *testing.T) {
	target := googleTagKeysTarget{ancestryIdentity(), false}
	for _, fault := range []string{"method", "host", "path", "parent", "projection", "page size", "malformed query", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://cloudresourcemanager.googleapis.com/v3/tagKeys", nil)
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
				req.URL.Path = "/v3/tagValues"
			case "parent":
				q.Set("parent", "projects/987654321")
			case "projection":
				q.Set("fields", "tagKeys(*)")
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
			guard := googleTagKeysHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe dispatch"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleTagKeysInstalled(t *testing.T) {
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
	for _, created := range []bool{false, true} {
		raw, err := c.readBackupTagKeys(ctx, common, "projects/"+common.projectNumber, created)
		if err != nil {
			t.Fatal("scoped key list", err)
		}
		var rows []json.RawMessage
		if json.Unmarshal(raw, &rows) != nil || rows == nil {
			t.Fatal("invalid inventory")
		}
	}
}
