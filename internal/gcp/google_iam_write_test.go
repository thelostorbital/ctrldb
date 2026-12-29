// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// Field projections of the simulated gcloud IAM commands. Production sends
// only official-client requests; these render the simulator's argv.
const (
	iamServiceAccountFields = "--format=json(email,name,projectId,uniqueId,disabled,etag)"
	iamKeyFields            = "--format=json(name,keyType)"
	iamRoleFields           = "--format=json(name,title,description,includedPermissions,stage,etag,deleted)"
	iamPolicyFields         = "--format=json(bindings,etag,version)"
)

// googleIAMSimulatedWrite applies an official-client IAM write to the shared
// simulator through the equivalent gcloud argv, run by the client's current
// runner, so etag conflicts, injected failures and intercepts apply to the
// write.
func googleIAMSimulatedWrite(t *testing.T, client *IAMClient, sim *iamSimulator, req *http.Request) (string, int, bool) {
	t.Helper()
	common := commandContext{account: testHumanAccount, project: testProject}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		body, _ = io.ReadAll(req.Body)
		// Requests other than writes (such as the token refresh) continue to
		// the identity fixture with their body intact.
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	file := func(raw []byte) string {
		path := filepath.Join(t.TempDir(), "write.json")
		if err := os.WriteFile(path, raw, iamDocumentMode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	accountPrefix := "/v1/projects/" + testProject + "/serviceAccounts/"
	rolePrefix := "/v1/projects/" + testProject + "/roles/"
	var arguments []string
	switch {
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodPost && req.URL.Path == "/v1/projects/"+testProject+"/serviceAccounts":
		var input struct {
			AccountID      string `json:"accountId"`
			ServiceAccount struct {
				DisplayName string `json:"displayName"`
				Description string `json:"description"`
			} `json:"serviceAccount"`
		}
		if json.Unmarshal(body, &input) != nil {
			t.Fatal("account create body")
		}
		arguments = globalArguments(common, "iam", "service-accounts", "create", input.AccountID,
			"--display-name="+input.ServiceAccount.DisplayName, "--description="+input.ServiceAccount.Description, iamServiceAccountFields)
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodDelete && strings.HasPrefix(req.URL.Path, "/v1/projects/-/serviceAccounts/"):
		uniqueID := strings.TrimPrefix(req.URL.Path, "/v1/projects/-/serviceAccounts/")
		if _, err := iamServiceAccountDeleteArguments(common, uniqueID); err != nil {
			t.Fatal(err)
		}
		arguments = globalArguments(common, "iam", "service-accounts", "delete", uniqueID, "--format=json")
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, accountPrefix) && strings.HasSuffix(req.URL.Path, ":setIamPolicy"):
		var input struct{ Policy json.RawMessage }
		if json.Unmarshal(body, &input) != nil {
			t.Fatal("account policy body")
		}
		email := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, accountPrefix), ":setIamPolicy")
		arguments = globalArguments(common, "iam", "service-accounts", "set-iam-policy", email, file(input.Policy), iamPolicyFields)
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodPost && req.URL.Path == "/v1/projects/"+testProject+"/roles":
		var input struct {
			RoleID string          `json:"roleId"`
			Role   json.RawMessage `json:"role"`
		}
		if json.Unmarshal(body, &input) != nil {
			t.Fatal("role create body")
		}
		arguments = globalArguments(common, "iam", "roles", "create", input.RoleID, "--file="+file(input.Role), iamRoleFields)
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodPatch && strings.HasPrefix(req.URL.Path, rolePrefix):
		arguments = globalArguments(common, "iam", "roles", "update", strings.TrimPrefix(req.URL.Path, rolePrefix), "--file="+file(body), iamRoleFields)
	case req.URL.Host == "iam.googleapis.com" && req.Method == http.MethodDelete && strings.HasPrefix(req.URL.Path, rolePrefix):
		arguments = globalArguments(common, "iam", "roles", "delete", strings.TrimPrefix(req.URL.Path, rolePrefix), "--etag="+req.URL.Query().Get("etag"), iamRoleFields)
	case req.URL.Host == "cloudresourcemanager.googleapis.com" && req.Method == http.MethodPost && req.URL.Path == "/v1/projects/"+testProject+":setIamPolicy":
		var input struct {
			Policy     json.RawMessage `json:"policy"`
			UpdateMask string          `json:"updateMask"`
		}
		if json.Unmarshal(body, &input) != nil || input.UpdateMask != "bindings,etag,version" {
			t.Fatal("project policy body or mask changed")
		}
		arguments = globalArguments(common, "projects", "set-iam-policy", common.project, file(input.Policy), iamPolicyFields)
	case req.URL.Host == "compute.googleapis.com" && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/setIamPolicy"):
		parts := strings.Split(req.URL.Path, "/")
		var input struct{ Policy json.RawMessage }
		if len(parts) != 10 || parts[4] != testProject || json.Unmarshal(body, &input) != nil {
			t.Fatal("subnet policy request changed")
		}
		arguments = globalArguments(common, "compute", "networks", "subnets", "set-iam-policy", parts[8], file(input.Policy), "--region="+parts[6], iamPolicyFields)
	default:
		return "", 0, false
	}
	result, err := iamRunnerFor(t, client).Run(context.Background(), runner.Request{Executable: testIAMGcloud, Arguments: arguments})
	if err != nil {
		status, text := http.StatusInternalServerError, result.Stderr.String()
		switch {
		case strings.Contains(text, "ABORTED") || strings.Contains(text, "ALREADY_EXISTS"):
			status = http.StatusConflict
		case strings.Contains(text, "NOT_FOUND"):
			status = http.StatusNotFound
		}
		return `{"error":{"message":"simulated"}}`, status, true
	}
	return string(result.Stdout), http.StatusOK, true
}

type iamWriteCase struct {
	name                      string
	command                   func(commandContext) iamCommand
	host, method, path, query string
	body, reply               string
}

// Expected requests are written out by hand from the pinned SDK commands.
func iamWriteCases() []iamWriteCase {
	policy := `{"bindings":[{"members":["serviceAccount:runner@example-project.iam.gserviceaccount.com"],"role":"roles/viewer"},{"condition":{"description":"","expression":"request.time < timestamp('2030-01-01T00:00:00Z')","title":"bounded"},"members":["user:operator@example.invalid"],"role":"roles/browser"}],"etag":"BwYAAAAAAAA=","version":3}`
	withDocument := func(c iamCommand, document string) iamCommand {
		c.write.document = []byte(document)
		return c
	}
	role := `{"title":"CtrlDB runner","description":"Fixture","includedPermissions":["storage.objects.get"],"stage":"GA"}`
	roleUpdate := `{"title":"CtrlDB runner","description":"Fixture","includedPermissions":["storage.objects.get"],"stage":"GA","etag":"BwYAAAAAAAA="}`
	projected := func(fields string, extra ...string) string {
		q := "alt=json"
		if len(extra) > 0 {
			q += "&" + extra[0]
		}
		return q + "&fields=" + fields + "&prettyPrint=false"
	}
	return []iamWriteCase{
		{"account create", func(c commandContext) iamCommand {
			return iamServiceAccountCreateArguments(c, "ctrldb-runner", "CtrlDB runner", "CtrlDB WF-TEST-01 runner")
		}, "iam.googleapis.com", "POST", "/v1/projects/example-project/serviceAccounts", projected("email%2Cname%2CprojectId%2CuniqueId%2Cdisabled%2Cetag"),
			`{"accountId":"ctrldb-runner","serviceAccount":{"displayName":"CtrlDB runner","description":"CtrlDB WF-TEST-01 runner"}}`, `{"email":"ctrldb-runner@example-project.iam.gserviceaccount.com","uniqueId":"123456789012345678901"}`},
		{"account delete", func(c commandContext) iamCommand {
			command, _ := iamServiceAccountDeleteArguments(c, "123456789012345678901")
			return command
		}, "iam.googleapis.com", "DELETE", "/v1/projects/-/serviceAccounts/123456789012345678901", "alt=json&prettyPrint=false", "", `{}`},
		{"account policy", func(c commandContext) iamCommand {
			return withDocument(iamServiceAccountPolicySetArguments(c, "ctrldb-runner@example-project.iam.gserviceaccount.com", "/unused"), policy)
		}, "iam.googleapis.com", "POST", "/v1/projects/example-project/serviceAccounts/ctrldb-runner@example-project.iam.gserviceaccount.com:setIamPolicy", projected("bindings%2Cetag%2Cversion"), `{"policy":` + policy + `}`, `{"etag":"BwYAAAAAAAE=","version":3}`},
		{"role create", func(c commandContext) iamCommand {
			return withDocument(iamRoleCreateArguments(c, "ctrldbRunner", "/unused"), role)
		}, "iam.googleapis.com", "POST", "/v1/projects/example-project/roles", projected("name%2Ctitle%2Cdescription%2CincludedPermissions%2Cstage%2Cetag%2Cdeleted"), `{"roleId":"ctrldbRunner","role":` + role + `}`, `{"name":"projects/example-project/roles/ctrldbRunner"}`},
		{"role update", func(c commandContext) iamCommand {
			return withDocument(iamRoleUpdateArguments(c, "ctrldbRunner", "/unused"), roleUpdate)
		}, "iam.googleapis.com", "PATCH", "/v1/projects/example-project/roles/ctrldbRunner", projected("name%2Ctitle%2Cdescription%2CincludedPermissions%2Cstage%2Cetag%2Cdeleted"), roleUpdate, `{"name":"projects/example-project/roles/ctrldbRunner"}`},
		{"role delete", func(c commandContext) iamCommand {
			return iamRoleDeleteArguments(c, "ctrldbRunner", "BwYAAAAAAAA=")
		}, "iam.googleapis.com", "DELETE", "/v1/projects/example-project/roles/ctrldbRunner", projected("name%2Ctitle%2Cdescription%2CincludedPermissions%2Cstage%2Cetag%2Cdeleted", "etag=BwYAAAAAAAA%3D"), "", `{"name":"projects/example-project/roles/ctrldbRunner","deleted":true}`},
		{"project policy", func(c commandContext) iamCommand {
			return withDocument(iamProjectPolicySetArguments(c, "/unused"), policy)
		}, "cloudresourcemanager.googleapis.com", "POST", "/v1/projects/example-project:setIamPolicy", projected("bindings%2Cetag%2Cversion"), `{"policy":` + policy + `,"updateMask":"bindings,etag,version"}`, `{"etag":"BwYAAAAAAAE=","version":3}`},
		{"subnet policy", func(c commandContext) iamCommand {
			return withDocument(iamSubnetworkPolicySetArguments(c, "fictional-subnet", "us-central1", "/unused"), policy)
		}, "compute.googleapis.com", "POST", "/compute/v1/projects/example-project/regions/us-central1/subnetworks/fictional-subnet/setIamPolicy", "fields=bindings%2Cetag%2Cversion", `{"policy":` + policy + `}`, `{"etag":"BwYAAAAAAAE=","version":3}`},
	}
}

func iamWriteFixture(t *testing.T, tc iamWriteCase, status int) (*IAMClient, *iamSimulator, *int) {
	t.Helper()
	sim := newIAMSimulator(t)
	c := testIAMClient(t, sim)
	user, _ := json.Marshal(map[string]any{"email": testHumanAccount, "verified_email": true})
	r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != tc.host || req.Method == http.MethodGet || (tc.host == "cloudresourcemanager.googleapis.com" && strings.HasSuffix(req.URL.Path, ":getIamPolicy")) {
			return base.RoundTrip(req)
		}
		*calls++
		deadline, ok := req.Context().Deadline()
		var sent []byte
		if req.Body != nil {
			sent, _ = io.ReadAll(req.Body)
		}
		if !ok || time.Until(deadline) > 30*time.Second || req.Method != tc.method || req.URL.EscapedPath() != tc.path || req.URL.RawQuery != tc.query || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != testProject || (tc.body == "") != (len(sent) == 0) || (tc.body != "" && !sameIAMWriteJSON(sent, []byte(tc.body))) {
			t.Fatal("unbound IAM mutation", req.Method, req.URL.String(), string(sent))
		}
		return inheritedRoleHTTPResponse(req, tc.reply, status), nil
	})
	c.googleIdentity = r
	return c, sim, calls
}

func TestGoogleIAMWriteEveryKind(t *testing.T) {
	cases := iamWriteCases()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, sim, calls := iamWriteFixture(t, tc, 200)
			common := commandContext{account: testHumanAccount, project: testProject}
			got, err := c.run(context.Background(), tc.command(common), false)
			if err != nil || string(got) != tc.reply || *calls != 1 || len(sim.calls) != 0 || sim.mutations != 0 {
				t.Fatal("mutation, response or fallback changed", err, string(got), *calls, sim.calls)
			}
		})
	}
}

func TestGoogleIAMWriteFailureIsFinal(t *testing.T) {
	for _, tc := range iamWriteCases() {
		for _, status := range []int{204, 302, 400, 401, 403, 404, 409, 412, 429, 500, 503} {
			c, sim, calls := iamWriteFixture(t, tc, status)
			got, err := c.run(context.Background(), tc.command(commandContext{account: testHumanAccount, project: testProject}), false)
			if err == nil || got != nil || *calls != 1 || len(sim.calls) != 0 || strings.Contains(err.Error(), "simulated") {
				t.Fatal("failure accepted, retried or fell back", tc.name, status, err, *calls)
			}
		}
	}
}

// With a configured identity no mutation reaches the SDK command, including
// one without a typed form or with a missing or altered document.
func TestGoogleIAMWriteRefusesBeforeDispatch(t *testing.T) {
	cases := iamWriteCases()
	common := commandContext{account: testHumanAccount, project: testProject}
	for name, command := range map[string]iamCommand{
		"untyped mutation": {iamSchemaProjectPolicySet, nil},
		"missing document": iamProjectPolicySetArguments(common, "/unused"),
		"version 1 policy": func() iamCommand {
			c := iamProjectPolicySetArguments(common, "/unused")
			c.write.document = []byte(`{"bindings":[],"etag":"BwYAAAAAAAA=","version":1}`)
			return c
		}(),
		"role update without etag": func() iamCommand {
			c := iamRoleUpdateArguments(common, "ctrldbRunner", "/unused")
			c.write.document = []byte(`{"title":"t","description":"d","includedPermissions":["a.b.c"],"stage":"GA"}`)
			return c
		}(),
		"foreign account policy": func() iamCommand {
			c := iamServiceAccountPolicySetArguments(common, "ctrldb-runner@other-project.iam.gserviceaccount.com", "/unused")
			c.write.document = []byte(`{"bindings":[],"etag":"BwYAAAAAAAA=","version":3}`)
			return c
		}(),
		"named account deletion": {iamSchemaServiceAccountDelete, &iamGoogleWrite{kind: iamWriteAccountDelete, common: common, uniqueID: "runner@example-project.iam.gserviceaccount.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, sim, calls := iamWriteFixture(t, cases[0], 200)
			got, err := c.run(context.Background(), command, false)
			if err == nil || got != nil || *calls != 0 || len(sim.calls) != 0 {
				t.Fatal("unsafe mutation dispatched or fell back", *calls, sim.calls)
			}
		})
	}
}

// The transport refuses a request that differs from the reviewed one and
// never sends a second request.
func TestGoogleIAMWriteRejectsUnboundRequests(t *testing.T) {
	var tc iamWriteCase
	for _, c := range iamWriteCases() {
		if c.name == "project policy" {
			tc = c
		}
	}
	common := commandContext{account: testHumanAccount, project: testProject}
	for _, mode := range []string{"method", "host", "path", "query", "binding", "mask", "missing body", "override", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			write := *tc.command(common).write
			expected, ok := googleIAMWriteRequestFor(write)
			if !ok {
				t.Fatal("fixture refused")
			}
			calls := 0
			tr := &googleIAMWriteHTTP{write: write, expected: expected, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, tc.reply, 200), nil
			})}
			body := tc.body
			switch mode {
			case "binding":
				body = strings.Replace(body, "roles/viewer", "roles/owner", 1)
			case "mask":
				body = strings.Replace(body, `"bindings,etag,version"`, `"bindings,etag,version,auditConfigs"`, 1)
			case "missing body":
				body = ""
			}
			req, err := http.NewRequest(tc.method, "https://"+tc.host+tc.path+"?"+tc.query, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if body == "" {
				req.Body = http.NoBody
			}
			switch mode {
			case "method":
				req.Method = http.MethodPut
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path = "/v1/projects/other-project:setIamPolicy"
			case "query":
				req.URL.RawQuery += "&updateMask=bindings"
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "GET")
			case "repeat":
				res, e := tr.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				_ = res.Body.Close()
				req, _ = http.NewRequest(tc.method, "https://"+tc.host+tc.path+"?"+tc.query, strings.NewReader(tc.body))
			}
			res, err := tr.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || res != nil || calls != want {
				t.Fatal("unbound or repeated mutation", calls)
			}
		})
	}
}
