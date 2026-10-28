// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeploymentIdentityAbsenceFreshNativeAndLegacy(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"absent", "existing", "duplicate", "foreign project", "malformed", "denied", "canceled", "invalid body"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				item := `{"email":"ctrldb-example-host@example-project.iam.gserviceaccount.com","projectId":"example-project","uniqueId":"6001"}`
				rows := `[]`
				switch fault {
				case "existing":
					rows = `[` + item + `]`
				case "duplicate":
					rows = `[` + item + `,` + item + `]`
				case "foreign project":
					rows = `[{"email":"other@other-project.iam.gserviceaccount.com","projectId":"other-project","uniqueId":"6002"}]`
				case "malformed":
					rows = `null`
				}
				calls := 0
				r := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts" || req.URL.Query().Get("fields") != "accounts(email,projectId,uniqueId),nextPageToken" {
						t.Fatal("unscoped list")
					}
					body, code := `{"accounts":[]}`, 200
					if calls > 1 {
						body = `{"accounts":` + rows + `}`
						if fault == "denied" {
							body, code = `{"error":{"message":"sensitive"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, code), nil
				}))
				var c *ReadClient
				var sdk string
				if native {
					c, _, sdk = googleSnapshotClientFixture(t, r)
				} else {
					c, sdk = testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				c.reuseIdentities()
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				scriptResponseSequence(t, sdk, "iam_service-accounts_list", `[]`, rows)
				if _, err := c.serviceAccounts(context.Background(), common); err != nil {
					t.Fatal("warm discovery", err)
				}
				if fault == "denied" {
					scriptResponse(t, sdk, "iam_service-accounts_list.2", `denied`, 23)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				body := []byte(`{"accountId":"ctrldb-example-host"}`)
				if fault == "invalid body" {
					body = []byte(`{`)
				}
				err := c.deploymentIdentityAbsent(ctx, common, body)
				if (err == nil) != (fault == "absent") {
					t.Fatal("absence decision", err)
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				want := 2
				if fault == "canceled" {
					want = 1
				}
				if native {
					if calls != want || strings.Contains(log, "iam service-accounts list") {
						t.Fatal("freshness/fallback", calls, want)
					}
				} else if strings.Count(log, "iam service-accounts list") != want {
					t.Fatal("legacy freshness", log)
				}
				for _, verb := range []string{" create ", " delete ", " set-iam-policy "} {
					if strings.Contains(log, verb) {
						t.Fatal("absence read mutated")
					}
				}
			})
		}
	}
}
