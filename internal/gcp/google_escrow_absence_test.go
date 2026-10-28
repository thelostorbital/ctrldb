// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func escrowRoleAbsenceRequest(t *testing.T, p *approvedPrivateNetwork) provision.ResourceCreationRequest {
	t.Helper()
	d := p.escrow.definition
	var body provision.HostReadRoleBody
	body.RoleID = d.ID
	body.Role.Title = d.Title
	body.Role.Description = d.Description
	body.Role.Stage = string(d.Stage)
	body.Role.IncludedPermissions = append([]string(nil), d.Permissions...)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return provision.ResourceCreationRequest{Body: raw}
}

func TestGoogleEscrowRoleAbsenceFreshNativeAndLegacy(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"absent", "unrelated", "present", "deleted", "missing etag", "bad etag", "foreign", "duplicate", "malformed", "denied", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				item := `{"name":"projects/example-project/roles/ctrldbEscrowWriter","etag":"AQAB"}`
				rows := `[]`
				switch fault {
				case "unrelated":
					rows = `[` + strings.ReplaceAll(item, "ctrldbEscrowWriter", "OtherRole") + `]`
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
				p, _ := googleEscrowRoleFixture(t, c)
				request := escrowRoleAbsenceRequest(t, p)
				wantDefinition, _ := json.Marshal(p.escrow.definition)
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				if err := p.prepareEscrowRole(context.Background(), common, request); err != nil {
					t.Fatal("initial absence", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				err := p.prepareEscrowRole(ctx, common, request)
				if (err == nil) != (fault == "absent" || fault == "unrelated") {
					t.Fatal("role absence changed", err)
				}
				got, _ := json.Marshal(p.escrow.definition)
				if string(got) != string(wantDefinition) {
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

func TestGoogleEscrowRoleAbsenceRequiresExactCatalogBeforeRead(t *testing.T) {
	for _, fault := range []string{"id", "title", "description", "stage", "permissions", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			reader := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid catalog reached provider")
				return nil, nil
			}))
			p, _ := googleEscrowRoleFixture(t, &ReadClient{googleIdentity: reader, commandTimeout: time.Second})
			request := escrowRoleAbsenceRequest(t, p)
			var body provision.HostReadRoleBody
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("fixture body")
			}
			switch fault {
			case "id":
				body.RoleID = "OtherRole"
			case "title":
				body.Role.Title = "Other title"
			case "description":
				body.Role.Description = "Other description"
			case "stage":
				body.Role.Stage = "DISABLED"
			case "permissions":
				body.Role.IncludedPermissions = []string{"secretmanager.versions.access"}
			}
			request.Body, _ = json.Marshal(body)
			if fault == "malformed" {
				request.Body = []byte(`{`)
			}
			if err := p.prepareEscrowRole(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, request); err == nil {
				t.Fatal("changed catalog accepted")
			}
		})
	}
}
