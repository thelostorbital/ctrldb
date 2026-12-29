// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const googleIAMRoleFixture = `{"name":"projects/example-project/roles/custom","title":"old","description":"prior revision","stage":"GA","etag":"etag-4","includedPermissions":["compute.instances.get"]}`

func TestGoogleIAMRoleObservesEveryRevision(t *testing.T) {
	for _, raw := range []string{googleIAMRoleFixture, strings.Replace(googleIAMRoleFixture, `"GA"`, `"DISABLED"`, 1), `{"deleted":true,` + googleIAMRoleFixture[1:], strings.Replace(googleIAMRoleFixture, `["compute.instances.get"]`, `[]`, 1)} {
		t.Run("revision", func(t *testing.T) {
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != "GET" || req.URL.Query().Get("fields") != googleIAMRoleProjection || req.URL.Path != "/v1/projects/example-project/roles/custom" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("wrong request")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			}))
			client := &IAMClient{googleIdentity: c.googleIdentity, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project"}
			want, err := iamParseRole([]byte(raw), common.project, "custom")
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				got, err := client.describeRole(context.Background(), common, "custom")
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("revision changed", err)
				}
			}
			if calls != 2 {
				t.Fatal("stale reuse")
			}
		})
	}
}

func TestGoogleIAMRoleRejectsFailureAndInterruption(t *testing.T) {
	for _, fault := range []string{"unknown", "duplicate", "wrong name", "missing etag", "null", "trailing", "oversize", "forbidden", "absent", "quota", "transient", "redirect", "identity", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			raw, code, calls := googleIAMRoleFixture, 200, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				switch fault {
				case "unknown":
					raw = `{"future":true,` + raw[1:]
				case "duplicate":
					raw = `{"etag":"other",` + raw[1:]
				case "wrong name":
					raw = strings.Replace(raw, "/custom", "/foreign", 1)
				case "missing etag":
					raw = strings.Replace(raw, `"etag-4"`, `""`, 1)
				case "null":
					raw = "null"
				case "trailing":
					raw += "{}"
				case "oversize":
					raw = strings.Repeat(" ", iamStdoutLimit+1)
				case "forbidden":
					code = 403
				case "absent":
					code = 404
				case "quota":
					code = 429
				case "transient":
					code = 503
				case "redirect":
					code = 302
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if code != 200 {
					raw = `{"error":{"message":"sensitive provider details"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			}))
			client := &IAMClient{googleIdentity: c.googleIdentity, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project"}
			if fault == "identity" {
				common.account = "foreign@example.com"
			}
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				client.commandTimeout = 50 * time.Millisecond
			}
			got, err := client.describeRole(ctx, common, "custom")
			if err == nil || got.Name != "" || calls > 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failed read accepted/replayed/leaked", err, calls)
			}
			if (fault == "identity" || fault == "canceled") && calls != 0 {
				t.Fatal("dispatch before identity")
			}
		})
	}
}

func connectGoogleIAMRole(t *testing.T, client *IAMClient, sim *iamSimulator) {
	t.Helper()
	user, _ := json.Marshal(map[string]any{"email": testHumanAccount, "verified_email": true})
	r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
	base := r.base
	common := commandContext{account: testHumanAccount, project: testProject}
	// Every IAM read passes through the client's runner as the equivalent
	// gcloud command, so read faults and replacements injected around it keep
	// their meaning. A read is an official-client observation, not a recorded
	// command: the simulator's call record keeps only writes and
	// Troubleshooter requests, as tests that refuse legacy reads expect.
	read := func(args ...string) (runner.Result, error) {
		recorded := len(sim.calls)
		result, err := iamRunnerFor(t, client).Run(context.Background(), runner.Request{Executable: testIAMGcloud, Arguments: globalArguments(common, args...)})
		if len(sim.calls) == recorded+1 {
			sim.calls = sim.calls[:recorded]
		}
		return result, err
	}
	failed := func(req *http.Request, result runner.Result, status int) *http.Response {
		if strings.Contains(result.Stderr.String(), "NOT_FOUND") {
			return inheritedRoleHTTPResponse(req, `{}`, 404)
		}
		return inheritedRoleHTTPResponse(req, `{"error":{"code":`+strconv.Itoa(status)+`}}`, status)
	}
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "policytroubleshooter.googleapis.com" {
			return googleIAMSimulatedTroubleshoot(t, client, req)
		}
		if raw, status, handled := googleIAMSimulatedWrite(t, client, sim, req); handled {
			return inheritedRoleHTTPResponse(req, raw, status), nil
		}
		if req.URL.Host == "cloudresourcemanager.googleapis.com" && strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			raw, _ := io.ReadAll(req.Body)
			var input googleProjectPolicyRequest
			if req.Method != "POST" || req.URL.Path != "/v1/projects/"+testProject+":getIamPolicy" || req.URL.Query().Get("fields") != string(projectPolicyBindings) || decodeVersionJSON(raw, &input) != nil || input.Options.Version != 3 {
				t.Fatal("project policy request changed")
			}
			result, err := read("projects", "get-iam-policy", testProject, iamPolicyFields)
			if err != nil {
				return failed(req, result, 403), nil
			}
			return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
		}
		if req.URL.Host == "compute.googleapis.com" && strings.HasSuffix(req.URL.Path, "/getIamPolicy") {
			parts := strings.Split(req.URL.Path, "/")
			if req.Method != "GET" || len(parts) != 10 || parts[4] != testProject || parts[5] != "regions" || parts[7] != "subnetworks" || req.URL.RawQuery != "fields=bindings%2Cetag%2Cversion" || (req.Body != nil && req.Body != http.NoBody) {
				t.Fatal("subnet policy request changed")
			}
			result, err := read("compute", "networks", "subnets", "get-iam-policy", parts[8], "--region="+parts[6], iamPolicyFields)
			if err != nil {
				return failed(req, result, 403), nil
			}
			return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
		}
		if req.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(req)
		}
		accountPrefix := "/v1/projects/" + testProject + "/serviceAccounts/"
		if req.Method == "POST" && strings.HasPrefix(req.URL.Path, accountPrefix) && strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			email := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, accountPrefix), ":getIamPolicy")
			if req.URL.Query().Get("fields") != googleIAMAccountPolicyProjection || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || (req.Body != nil && req.Body != http.NoBody) {
				t.Fatal("account policy request changed")
			}
			result, err := read("iam", "service-accounts", "get-iam-policy", email, iamPolicyFields)
			if err != nil {
				return failed(req, result, 403), nil
			}
			if _, ok := sim.accounts[email]; !ok {
				return inheritedRoleHTTPResponse(req, `{}`, 404), nil
			}
			return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
		}
		if req.Method == "GET" && strings.HasPrefix(req.URL.Path, accountPrefix) {
			email := strings.TrimPrefix(req.URL.Path, accountPrefix)
			if strings.HasSuffix(email, "/keys") {
				email = strings.TrimSuffix(email, "/keys")
				if req.URL.Query().Get("fields") != googleIAMKeysProjection || req.URL.Query().Get("keyTypes") != "USER_MANAGED" {
					t.Fatal("key projection or filter changed")
				}
				result, err := read("iam", "service-accounts", "keys", "list", "--iam-account="+email, "--managed-by=user", iamKeyFields)
				if err != nil {
					return failed(req, result, 403), nil
				}
				if _, ok := sim.accounts[email]; !ok {
					return inheritedRoleHTTPResponse(req, `{}`, 404), nil
				}
				var listed []iamKeyWire
				if json.Unmarshal(result.Stdout, &listed) != nil {
					return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
				}
				rows := make([]iamKeyWire, 0, len(listed))
				for range listed {
					rows = append(rows, iamKeyWire{Name: "projects/" + testProject + "/serviceAccounts/" + email + "/keys/fictional", KeyType: "USER_MANAGED"})
				}
				raw, _ := json.Marshal(struct {
					Keys []iamKeyWire `json:"keys"`
				}{rows})
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			}
			if req.URL.Query().Get("fields") != googleIAMAccountProjection {
				t.Fatal("account metadata projection changed")
			}
			result, err := read("iam", "service-accounts", "describe", email, iamServiceAccountFields)
			if err != nil {
				return failed(req, result, 503), nil
			}
			return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
		}
		if req.Method == "GET" && req.URL.Path == "/v1/projects/"+testProject+"/serviceAccounts" {
			if req.URL.Query().Get("fields") != googleServiceAccountsProjection {
				t.Fatal("account list projection changed")
			}
			result, err := read("iam", "service-accounts", "list", "--format=json(email,projectId,uniqueId)")
			if err != nil {
				return failed(req, result, 503), nil
			}
			var rows []serviceAccountWire
			if json.Unmarshal(result.Stdout, &rows) != nil || rows == nil {
				// A malformed inventory reaches the client unchanged.
				return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].Email < rows[j].Email })
			raw, _ := json.Marshal(map[string]any{"accounts": rows})
			return inheritedRoleHTTPResponse(req, string(raw), 200), nil
		}
		if req.Method == "GET" && req.URL.Path == "/v1/projects/"+testProject+"/roles" {
			if req.URL.Query().Get("showDeleted") != "true" || req.URL.Query().Get("fields") != googleRolesProjection {
				t.Fatal("role list projection changed")
			}
			result, err := read("iam", "roles", "list", "--show-deleted", "--format=json(name,deleted)")
			if err != nil {
				return failed(req, result, 503), nil
			}
			var rows []roleWire
			if json.Unmarshal(result.Stdout, &rows) != nil || rows == nil {
				return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
			raw, _ := json.Marshal(map[string]any{"roles": rows})
			return inheritedRoleHTTPResponse(req, string(raw), 200), nil
		}
		prefix := "/v1/projects/" + testProject + "/roles/"
		if req.Method != "GET" || !strings.HasPrefix(req.URL.Path, prefix) {
			t.Fatal("unexpected capability")
		}
		result, err := read("iam", "roles", "describe", strings.TrimPrefix(req.URL.Path, prefix), iamRoleFields)
		if err != nil {
			return failed(req, result, 503), nil
		}
		return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
	})
	client.googleIdentity = r
}

func TestGoogleIAMRoleApplyAndRollbackPreservePriorRevision(t *testing.T) {
	simulator := newIAMSimulator(t)
	prior := iamRoleDocument{Title: "old", Description: "old", IncludedPermissions: []string{"compute.instances.get", "compute.snapshots.create"}, Stage: "GA"}
	simulator.roles[IAMTestOperatorRoleID] = iamSimulatedRole{document: prior, etag: 4}
	preexisting := "ctrldb-test-vm@example-project.iam.gserviceaccount.com"
	simulator.accounts[preexisting] = "100000000000000000009"
	client := testIAMClient(t, simulator)
	connectGoogleIAMRole(t, client, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatalf("ApplyIdentities() error = %v", err)
	}
	if len(record.UpdatedRoles) != 1 || record.UpdatedRoles[0].ID != IAMTestOperatorRoleID || record.UpdatedRoles[0].Prior.Etag != "role-etag-4" ||
		len(record.CreatedRoles) != 4 || len(record.CreatedServiceAccounts) != 3 {
		t.Fatalf("record = %#v", record)
	}
	if !iamRoleMatches(mustRole(t, simulator, IAMTestOperatorRoleID), IAMTestOperatorRole()) {
		t.Fatal("drifted role was not converged")
	}
	rollback, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
	if err != nil {
		t.Fatalf("RollbackIdentities() error = %v", err)
	}
	if len(rollback.RestoredRoles) != 1 || len(rollback.DeletedRoles) != 4 || len(rollback.DeletedServiceAccounts) != 3 {
		t.Fatalf("rollback = %#v", rollback)
	}
	restored := mustRole(t, simulator, IAMTestOperatorRoleID)
	if restored.Title != "old" || len(restored.Permissions) != 2 {
		t.Fatalf("restored role = %#v", restored)
	}
	if _, exists := simulator.accounts[preexisting]; !exists {
		t.Fatal("rollback deleted a preexisting service account")
	}
}

func TestGoogleIAMRoleFailedObservationStopsRoleMutation(t *testing.T) {
	for _, fault := range []string{"identity", "drift", "permission", "canceled", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			sim.roles[IAMTestOperatorRoleID] = iamSimulatedRole{document: iamRoleDocument{Title: "old", Stage: "DISABLED"}, etag: 4}
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			base := c.googleIdentity.base
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host == "iam.googleapis.com" {
					if fault == "permission" {
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
					if fault == "drift" {
						return inheritedRoleHTTPResponse(req, googleIAMRoleFixture, 200), nil
					}
				}
				return base.RoundTrip(req)
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			common := commandContext{account: testHumanAccount, project: testProject}
			if fault == "canceled" {
				cancel()
			}
			record := IAMIdentitiesRecord{OperationID: testOperationID, StepID: "t5-identities", Attempt: 1}
			authorize := func() error { return nil }
			if fault == "unapproved" {
				authorize = func() error { return iamError(IAMFailureAuthorization, "approval") }
			}
			if err := c.applyRoles(ctx, common, testDesired(t), &record, authorize); err == nil || sim.mutations != 0 {
				t.Fatal("failed observation or authorization allowed mutation", err, sim.mutations)
			}
		})
	}
}

func TestGoogleIAMRoleInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit compatibility target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.projectNumber == "" {
		t.Fatal("explicit project identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	raw, err := r.customRoles(ctx, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber})
	if err != nil {
		t.Fatal("live role inventory failed", err)
	}
	var roles []struct {
		Name    string `json:"name"`
		Deleted bool   `json:"deleted"`
	}
	if json.Unmarshal(raw, &roles) != nil {
		t.Fatal("invalid inventory")
	}
	prefix := "projects/" + common.project + "/roles/"
	for _, role := range roles {
		if !strings.HasPrefix(role.Name, prefix+"ctrldb") {
			continue
		}
		id := strings.TrimPrefix(role.Name, prefix)
		c := &IAMClient{googleIdentity: r, commandTimeout: iamMaxCommandTimeout}
		first, err := c.describeRole(ctx, common, id)
		if err != nil {
			t.Fatal("live role observation failed", err)
		}
		second, err := c.describeRole(ctx, common, id)
		if err != nil || !reflect.DeepEqual(first, second) || first.Deleted != role.Deleted {
			t.Fatal("live role observation changed", err)
		}
		return
	}
	t.Fatal("no scoped CtrlDB role available for verification")
}

// googleIAMSimulatedTroubleshoot answers one Troubleshooter request from the
// IAM simulator, recorded as the equivalent troubleshoot-policy command so
// call counts and injected command failures keep their meaning.
func googleIAMSimulatedTroubleshoot(t *testing.T, client *IAMClient, req *http.Request) (*http.Response, error) {
	t.Helper()
	raw, _ := io.ReadAll(req.Body)
	var input struct {
		AccessTuple json.RawMessage `json:"accessTuple"`
	}
	var tuple struct {
		Principal        string `json:"principal"`
		FullResourceName string `json:"fullResourceName"`
		Permission       string `json:"permission"`
		ConditionContext *struct {
			Resource struct {
				Name    string `json:"name"`
				Service string `json:"service"`
				Type    string `json:"type"`
			} `json:"resource"`
		} `json:"conditionContext"`
	}
	if req.Method != http.MethodPost || req.URL.Path != "/v3beta/iam:troubleshoot" || json.Unmarshal(raw, &input) != nil || json.Unmarshal(input.AccessTuple, &tuple) != nil {
		t.Fatal("troubleshoot request changed")
	}
	args := []string{"policy-intelligence", "troubleshoot-policy", "iam", tuple.FullResourceName, "--principal-email=" + tuple.Principal, "--permission=" + tuple.Permission}
	if c := tuple.ConditionContext; c != nil {
		args = append(args, "--resource-name="+c.Resource.Name, "--resource-type="+c.Resource.Type, "--resource-service="+c.Resource.Service)
	}
	args = append(args, "--account="+testHumanAccount, "--project="+testProject, "--quiet", "--verbosity=error")
	result, err := iamRunnerFor(t, client).Run(req.Context(), runner.Request{Executable: testIAMGcloud, Arguments: args})
	if err != nil {
		return inheritedRoleHTTPResponse(req, `{"error":{"code":503}}`, 503), nil
	}
	var wire diskLabelIAMWire
	if json.Unmarshal(result.Stdout, &wire) != nil || wire.Decision.Overall == "" {
		// Malformed simulator decisions reach the client unchanged.
		return inheritedRoleHTTPResponse(req, string(result.Stdout), 200), nil
	}
	// Echo the simulator's tuple and condition context, so a decision for
	// another principal or resource reaches the client as the provider sent it.
	echoed := map[string]any{"principal": wire.Decision.Tuple.Principal, "fullResourceName": wire.Decision.Tuple.Resource, "permission": wire.Decision.Tuple.Permission}
	if tuple.ConditionContext != nil {
		echoed["conditionContext"] = map[string]any{"resource": wire.Context.Resource}
	}
	out, _ := json.Marshal(map[string]any{
		"accessTuple":            echoed,
		"overallAccessState":     wire.Decision.Overall,
		"allowPolicyExplanation": map[string]any{"allowAccessState": wire.Decision.Allow},
		"denyPolicyExplanation":  map[string]any{"denyAccessState": wire.Decision.Deny},
		"pabPolicyExplanation":   map[string]any{"principalAccessBoundaryAccessState": wire.Decision.Boundary},
	})
	return inheritedRoleHTTPResponse(req, string(out), 200), nil
}
