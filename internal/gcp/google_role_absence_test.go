// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleHostRoleAbsenceFreshNativeAndLegacy(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"absent", "unrelated", "present", "deleted", "missing etag", "bad etag", "foreign", "duplicate", "malformed", "denied", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				item := `{"name":"projects/example-project/roles/ctrldbHostRead_example","etag":"AQAB"}`
				rows := `[]`
				switch fault {
				case "unrelated":
					rows = `[` + strings.ReplaceAll(item, "ctrldbHostRead_example", "OtherRole") + `]`
				case "present":
					rows = `[` + item + `]`
				case "deleted":
					rows = `[` + strings.TrimSuffix(item, `}`) + `,"deleted":true}]`
				case "missing etag":
					rows = `[{"name":"projects/example-project/roles/OtherRole"}]`
				case "bad etag":
					rows = `[{"name":"projects/example-project/roles/OtherRole","etag":"bad etag"}]`
				case "foreign":
					rows = `[{"name":"projects/foreign-project/roles/OtherRole","etag":"AQAB"}]`
				case "duplicate":
					rows = `[` + item + `,` + item + `]`
				case "malformed":
					rows = `null`
				}
				calls := 0
				reader := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/roles" || req.URL.Query().Get("fields") != "roles(name,etag,deleted),nextPageToken" || req.URL.Query().Get("view") != "BASIC" || req.URL.Query().Get("showDeleted") != "true" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("role list scope/projection")
					}
					body, code := `{"roles":[]}`, 200
					if calls > 1 {
						body = `{"roles":` + rows + `}`
						if fault == "denied" {
							body, code = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, code), nil
				}))
				var c *ReadClient
				var sdk string
				if native {
					c, _, sdk = googleSnapshotClientFixture(t, reader)
				} else {
					c, sdk = testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				scriptResponseSequence(t, sdk, "iam_roles_list", `[]`, rows)
				if fault == "denied" {
					scriptResponse(t, sdk, "iam_roles_list.2", `denied`, 23)
				}
				c.reuseIdentities()
				p, stage, _ := googleHostRoleFixture(t, c)
				body, _ := json.Marshal(stage.roleRequest)
				request := provision.ResourceCreationRequest{Body: body}
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				if err := p.prepareHostRole(context.Background(), common, stage, request); err != nil {
					t.Fatal("initial absence", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				err := p.prepareHostRole(ctx, common, stage, request)
				if (err == nil) != (fault == "absent" || fault == "unrelated") {
					t.Fatal("role absence changed", err)
				}
				got, _ := json.Marshal(stage.roleRequest)
				if string(got) != string(body) {
					t.Fatal("creation request changed")
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				want := 2
				if fault == "canceled" {
					want = 1
				}
				if native {
					if calls != want || strings.Contains(log, "iam roles list") {
						t.Fatal("count or legacy fallback", calls, want)
					}
				} else if strings.Count(log, "iam roles list") != want {
					t.Fatal("legacy freshness", log)
				}
				for _, verb := range []string{" create ", " delete ", " update ", " set-iam-policy "} {
					if strings.Contains(log, verb) {
						t.Fatal("absence mutated")
					}
				}
			})
		}
	}
}

func TestGoogleRoleEtagsPaginationAndRejections(t *testing.T) {
	for _, fault := range []string{"none", "cycle", "duplicate", "second denied", "null etag", "unknown field", "malformed", "quota", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			r := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Query().Get("fields") != googleRolesEtagsProjection || req.URL.Query().Get("pageSize") != "300" {
					t.Fatal("etag projection")
				}
				body, code := `{"roles":[{"name":"projects/example-project/roles/First","etag":"AQAB"}],"nextPageToken":"two"}`, 200
				if calls == 2 {
					if req.URL.Query().Get("pageToken") != "two" {
						t.Fatal("page token lost")
					}
					body = `{"roles":[{"name":"projects/example-project/roles/Retired","etag":"ACAB","deleted":true}]}`
					switch fault {
					case "cycle":
						body = `{"nextPageToken":"two"}`
					case "duplicate":
						body = `{"roles":[{"name":"projects/example-project/roles/First","etag":"ACAB"}]}`
					case "second denied":
						code = 403
					case "null etag":
						body = `{"roles":[{"name":"projects/example-project/roles/Retired","etag":null}]}`
					case "unknown field":
						body = `{"roles":[{"name":"projects/example-project/roles/Retired","etag":"ACAB","includedPermissions":[]}]}`
					case "malformed":
						body = `{`
					}
				}
				if fault == "quota" {
					code = 429
				}
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if code != 200 {
					body = `{"error":{"message":"sensitive"}}`
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			}))
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			if fault == "deadline" {
				c.commandTimeout = 30 * time.Millisecond
			}
			raw, err := c.customRolesWithEtags(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if fault == "none" {
				var rows []googleRoleListWire
				if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 2 || rows[0].Etag != "AQAB" || rows[1].Etag != "ACAB" || !rows[1].Deleted {
					t.Fatal("etag pagination", err)
				}
			} else if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe partial list", err)
			}
			want := 2
			if fault == "quota" || fault == "deadline" {
				want = 1
			}
			if calls != want {
				t.Fatal("retry count", calls, want)
			}
		})
	}
}

func TestGoogleRoleEtagsCapability(t *testing.T) {
	for _, fault := range []string{"method", "body", "projection", "view", "duplicate", "malformed query", "conditional", "retarget"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/projects/example-project/roles", nil)
			q := req.URL.Query()
			q.Set("fields", googleRolesEtagsProjection)
			q.Set("pageSize", "300")
			q.Set("showDeleted", "true")
			q.Set("view", "BASIC")
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			switch fault {
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "projection":
				q.Set("fields", googleRolesProjection)
			case "view":
				q.Set("view", "FULL")
			case "duplicate":
				q.Add("fields", googleRolesEtagsProjection)
			case "conditional":
				req.Header.Set("If-None-Match", "stale")
			case "retarget":
				req.URL.Path = "/v1/projects/foreign-project/roles"
			}
			req.URL.RawQuery = q.Encode()
			if fault == "malformed query" {
				req.URL.RawQuery += "&%zz"
			}
			guard := googleRolesHTTP{parent: "projects/example-project", includeEtags: true, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleRoleEtagsInstalled(t *testing.T) {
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
	raw, err := c.customRolesWithEtags(ctx, common)
	if err != nil {
		t.Fatal("scoped roles", err)
	}
	var rows []googleRoleListWire
	if decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil {
		t.Fatal("role schema")
	}
	for _, row := range rows {
		if !strings.HasPrefix(row.Name, "projects/"+common.project+"/roles/") || !iamEtagPattern.MatchString(row.Etag) {
			t.Fatal("role etag/parent")
		}
	}
	plain, err := r.customRoles(ctx, googleIdentityTarget{common.account, common.project, common.projectNumber})
	if err != nil {
		t.Fatal("discovery comparison", err)
	}
	var original []roleWire
	if json.Unmarshal(plain, &original) != nil || len(rows) != len(original) {
		t.Fatal("projection count")
	}
	for i, row := range rows {
		if row.Name != original[i].Name || row.Deleted != original[i].Deleted {
			t.Fatal("projection identity changed")
		}
	}
	t.Log("scoped roles with etags", len(rows))
}
