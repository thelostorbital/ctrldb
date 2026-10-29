// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	computeapi "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

func TestGoogleApplicationFirewallOperation(t *testing.T) {
	body, _, _ := applicationFirewallFixture(t)
	for _, fault := range []string{"none", "null error", "legacy", "existing", "uncertain insert", "denied", "absent", "quota", "unavailable", "name", "malformed", "provider error", "oversized", "canceled", "timeout", "project"} {
		t.Run(fault, func(t *testing.T) {
			m := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
			if fault == "existing" {
				m.existing = true
			}
			if fault == "uncertain insert" {
				m.failInsert = true
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "legacy" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-1", `{"name":"operation-1","status":"RUNNING"}`, `{"name":"operation-1","status":"DONE"}`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls > 2 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/operations/operation-1" || req.URL.Query().Get("fields") != "name,status,error" || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("operation scope/projection/retry")
				}
				raw, status := `{"name":"operation-1","status":"RUNNING"}`, 200
				if calls == 2 {
					raw = `{"name":"operation-1","status":"DONE"}`
					switch fault {
					case "null error":
						raw = `{"name":"operation-1","status":"DONE","error":null}`
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "name":
						raw = `{"name":"operation-foreign","status":"DONE"}`
					case "malformed":
						raw = `{`
					case "provider error":
						raw = `{"name":"operation-1","status":"DONE","error":{"errors":[{"message":"sensitive detail"}]}}`
					case "oversized":
						raw = strings.Repeat("x", int(readStdoutLimit)+1)
					case "canceled":
						cancel()
					case "timeout":
						raw = `{"name":"operation-1","status":"RUNNING"}`
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"sensitive detail"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			ops := m.ops()
			if fault == "timeout" {
				ops.wait = func(context.Context, time.Duration) error { m.now = m.now.Add(3 * time.Minute); return nil }
			}
			ops.operation = func(name string) ([]byte, error) {
				m.log = append(m.log, "read:operations:describe")
				return c.readApplicationFirewallOperation(ctx, common, name)
			}
			got, err := installApplicationFirewall(ctx, ops, body, "example-project")
			success := fault == "none" || fault == "null error" || fault == "legacy"
			if success {
				baseline := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
				want, e := installApplicationFirewall(context.Background(), baseline.ops(), body, "example-project")
				if err != nil || e != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("application rule evidence changed", err, e)
				}
			} else if err == nil || !reflect.DeepEqual(got, DeploymentApplicationFirewall{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe application firewall result", err)
			}
			wantCalls := 2
			if fault == "existing" || fault == "uncertain insert" || fault == "project" || fault == "legacy" {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatal("operation dispatch count", calls, wantCalls)
			}
			log := strings.Join(m.log, ",")
			wantInserts := 1
			if fault == "existing" {
				wantInserts = 0
			}
			if strings.Count(log, "insert") != wantInserts || !strings.HasPrefix(log, "read:firewall-rules:list") {
				t.Fatal("absence/insert order", log)
			}
			wantReadbacks := 0
			if success {
				wantReadbacks = 2
			}
			if strings.Count(log, "read:firewall-rules:describe") != wantReadbacks {
				t.Fatal("readback after failed operation", log)
			}
			commandLog := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(commandLog, "operations describe operation-1") != 2 || !strings.Contains(commandLog, "--format=json(name,status,error)") {
					t.Fatal("legacy exact projection/freshness")
				}
			} else if strings.Contains(commandLog, "compute ") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleGlobalOperationProjectionModes(t *testing.T) {
	for _, kind := range []googleGlobalOperationKind{googleGlobalSubmittedOperation, googleGlobalStatusOperation, googleGlobalOperationKind(255)} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		base, calls := r.base, 0
		r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host != "compute.googleapis.com" {
				return base.RoundTrip(req)
			}
			calls++
			if kind.fields() == "" || req.URL.Query().Get("fields") != kind.fields() {
				t.Fatal("projection escaped closed modes")
			}
			return inheritedRoleHTTPResponse(req, `{"status":"DONE","name":"operation-example"}`, 200), nil
		})
		c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
		raw, err := c.readGlobalOperationProjection(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, "operation-example", kind)
		if kind.fields() == "" {
			if err == nil || len(raw) != 0 || calls != 0 {
				t.Fatal("invalid mode dispatched")
			}
		} else {
			if err != nil || calls != 1 || string(raw) != "{\n  \"name\": \"operation-example\",\n  \"status\": \"DONE\"\n}\n" {
				t.Fatal("projection/printer changed", err)
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 {
				t.Fatal("projection encoding")
			}
		}
	}
}

func TestGoogleApplicationFirewallOperationInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	name := os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION")
	id, targetID := os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION_ID"), os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION_TARGET_ID")
	if !networkNamePattern.MatchString(name) || !validNetworkID(id) || !validNetworkID(targetID) {
		t.Fatal("recorded identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.readApplicationFirewallOperation(ctx, common, name)
		if err != nil {
			t.Fatal("live reduced operation read failed")
		}
		var op struct {
			Name   string          `json:"name"`
			Status string          `json:"status"`
			Error  json.RawMessage `json:"error"`
		}
		if decodeNetworkProviderJSON(raw, &op) != nil || op.Name != name || op.Status != "DONE" || len(op.Error) != 0 {
			t.Fatal("reduced projection mismatch")
		}
		if pass > 0 && string(raw) != string(previous) {
			t.Fatal("completed operation changed")
		}
		previous = raw
	}
	independent, err := computeapi.NewService(ctx, option.WithAuthCredentialsFile(option.AuthorizedUser, filename), option.WithQuotaProject(common.project))
	if err != nil {
		t.Fatal("independent reader setup failed")
	}
	full, err := independent.GlobalOperations.Get(common.project, name).Context(ctx).Do()
	if err != nil || full == nil {
		t.Fatal("independent operation read failed")
	}
	if full.Name != name || strconv.FormatUint(full.Id, 10) != id || strconv.FormatUint(full.TargetId, 10) != targetID || full.Status != "DONE" || full.Error != nil {
		t.Fatal("original operation identity mismatch")
	}
	t.Log("two fresh reduced-projection reads agree with independent full Get and recorded operation/target identities; no mutations")
}
