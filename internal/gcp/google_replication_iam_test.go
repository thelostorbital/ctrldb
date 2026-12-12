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
)

func googleReplicationProvider(t *testing.T, target sdkReplicationIAMTarget, overall, allow, deny, boundary string) string {
	t.Helper()
	raw := replicationIAMFixture(t, target, backupAccessWire(overall, allow, deny), boundary)
	var d projectIAMDecision
	if json.Unmarshal([]byte(raw), &d) != nil {
		t.Fatal("fixture")
	}
	result, _ := json.Marshal(map[string]any{"accessTuple": d.Tuple, "overallAccessState": d.Overall, "allowPolicyExplanation": map[string]string{"allowAccessState": d.Allow}, "denyPolicyExplanation": map[string]string{"denyAccessState": d.Deny}, "pabPolicyExplanation": map[string]string{"principalAccessBoundaryAccessState": d.Boundary}})
	return string(result)
}

func TestGoogleReplicationIAMConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "no grant", "deny", "token email", "token numeric", "act as", "boundary unknown", "missing boundary", "unknown allow", "wrong principal", "wrong resource", "wrong permission", "condition context", "case alias", "duplicate", "trailing", "oversize", "quota", "unavailable", "forbidden", "absent", "redirect", "canceled", "deadline", "identity", "number", "invalid target", "output limit", "credentials changed"} {
		t.Run(fault, func(t *testing.T) {
			target := replicationIAMFixtureTarget()
			if fault == "token email" || fault == "token numeric" || fault == "act as" {
				target.Permission = "iam.serviceAccounts.getAccessToken"
				leaf := "writer@example-project.iam.gserviceaccount.com"
				if fault == "token numeric" {
					leaf = "123456789012345678901"
				}
				if fault == "act as" {
					target.Permission = "iam.serviceAccounts.actAs"
				}
				target.Resource = "//iam.googleapis.com/projects/example-project/serviceAccounts/" + leaf
			}
			overall, allow, deny := "CAN_ACCESS", "GRANTED", "NOT_DENIED"
			expected := backupAccessGranted
			if fault == "no grant" {
				overall, allow = "CANNOT_ACCESS", "NOT_GRANTED"
				expected = backupAccessNoGrant
			}
			if fault == "deny" {
				overall, deny = "CANNOT_ACCESS", "DENIED"
				expected = backupAccessDenied
			}
			raw := googleReplicationProvider(t, target, overall, allow, deny, "PAB_ACCESS_STATE_NOT_ENFORCED")
			switch fault {
			case "boundary unknown":
				raw = strings.ReplaceAll(raw, "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
			case "missing boundary":
				raw = strings.ReplaceAll(raw, `"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_NOT_ENFORCED"`, ``)
			case "unknown allow":
				raw = strings.ReplaceAll(raw, "ALLOW_ACCESS_STATE_GRANTED", "ALLOW_ACCESS_STATE_UNKNOWN_INFO")
			case "wrong principal":
				raw = strings.ReplaceAll(raw, target.Principal, "foreign@example.invalid")
			case "wrong resource":
				raw = strings.ReplaceAll(raw, target.Resource, "//cloudresourcemanager.googleapis.com/projects/foreign-project")
			case "wrong permission":
				raw = strings.ReplaceAll(raw, target.Permission, "storagetransfer.jobs.delete")
			case "condition context":
				raw = strings.Replace(raw, `"accessTuple":{`, `"accessTuple":{"conditionContext":{},`, 1)
			case "case alias":
				raw = strings.Replace(raw, `"overallAccessState":`, `"OverallAccessState":`, 1)
			case "duplicate":
				raw = strings.Replace(raw, `"overallAccessState":`, `"overallAccessState":"CAN_ACCESS","overallAccessState":`, 1)
			case "trailing":
				raw += `{}`
			case "oversize":
				raw = strings.Repeat(" ", readStdoutLimit+1)
			}
			user := strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid")
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			c, sdk := googleSnapshotClientFixture(t, r)
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: "123456789"}, request: c.identitySnapshotRequest()}
			if fault == "number" {
				reader.common.projectNumber = "987654321"
			}
			if fault == "deadline" {
				reader.request.Timeout = 20 * time.Millisecond
			}
			if fault == "output limit" {
				reader.request.StdoutLimitBytes = 1
			}
			if fault == "invalid target" {
				target.Permission = "secretmanager.versions.access"
			}
			base := r.base
			calls := 0
			quotaRefused := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					response, err := base.RoundTrip(req)
					if fault == "credentials changed" && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						if e := os.WriteFile(r.filename, []byte(`{}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return response, err
				}
				if fault == "quota" && !quotaRefused {
					// Another client in the project used the shared per-minute quota.
					quotaRefused = true
					return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"quota"}}`)), Request: req}, nil
				}
				calls++
				if calls > 1 {
					t.Fatal("unexpected retry")
				}
				body, _ := io.ReadAll(req.Body)
				var input struct {
					Tuple googleProjectIAMTuple `json:"accessTuple"`
				}
				if decodeVersionJSON(body, &input) != nil || !backupAuditExactJSON(body, "accessTuple principal fullResourceName permission") || input.Tuple.Principal != target.Principal || input.Tuple.Resource != target.Resource || input.Tuple.Permission != target.Permission || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != target.Project {
					t.Fatal("unbound/fabricated replication tuple")
				}
				status := 200
				switch fault {
				case "unavailable":
					status = 503
				case "forbidden":
					status = 403
				case "absent":
					status = 404
				case "redirect":
					status = 302
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := reader.readReplicationDecision(ctx, backupReplicationProbe{target.Principal, target.Permission, target.Resource, expected})
			pass := fault == "none" || fault == "quota" || fault == "no grant" || fault == "deny" || fault == "token email" || fault == "token numeric" || fault == "act as" || fault == "credentials changed"
			if pass {
				want, parseErr := parseReplicationIAM([]byte(replicationIAMFixture(t, target, backupAccessWire(overall, allow, deny), "PAB_ACCESS_STATE_NOT_ENFORCED")), target, expected)
				if err != nil || parseErr != nil || got != want || calls != 1 {
					t.Fatal("canonical replication evidence changed", err, calls)
				}
			} else if err == nil || got != (projectIAMDecision{}) {
				t.Fatal("unsafe replication decision accepted", fault)
			}
			if (fault == "identity" || fault == "number" || fault == "invalid target" || fault == "canceled") && calls != 0 {
				t.Fatal("invalid input reached provider")
			}
			if fault == "quota" && !quotaRefused {
				t.Fatal("quota refusal not exercised")
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleReplicationIAMMatrixHashAndFreshness(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, mode := range []string{"enabled", "disabled", "wrong project", "late unknown", "late unexpected grant", "drift"} {
		t.Run(mode, func(t *testing.T) {
			request := backupTransferFixture(t)
			operator := "operator@example.invalid"
			enabled := mode != "disabled"
			probes, err := backupReplicationProbes(request, operator, enabled)
			if err != nil || len(probes) != 8 {
				t.Fatal(err)
			}
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			provider := make([]string, len(probes))
			for i, p := range probes {
				target := sdkReplicationIAMTarget{operator, request.Home.Configuration.Project(), p.Principal, p.Permission, p.Resource}
				overall, allow := "CAN_ACCESS", "GRANTED"
				if p.Expected == backupAccessNoGrant {
					overall, allow = "CANNOT_ACCESS", "NOT_GRANTED"
				}
				provider[i] = googleReplicationProvider(t, target, overall, allow, "NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
			}
			common := commandContext{account: operator, project: request.Home.Configuration.Project(), projectNumber: request.Home.ProjectNumber}
			reader, err := c.prepareBackupAccessReader(context.Background(), common)
			if err != nil {
				t.Fatal(err)
			}
			// The baseline hash is one ordered read of the unmodified provider
			// decisions through a separate official-client fixture.
			user := strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid")
			project := strings.ReplaceAll(identityProjectFixture, "123456789", common.projectNumber)
			baseline, _ := identityReaderFixture(t, user, project, 200)
			baselineBase := baseline.base
			baselineCalls := 0
			baseline.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return baselineBase.RoundTrip(req)
				}
				if baselineCalls >= len(probes) {
					t.Fatal("baseline replay")
				}
				raw := provider[baselineCalls]
				baselineCalls++
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = baseline
			expected := backupReplicationExpectation{operator: operator, runGrant: enabled}
			want, err := reader.readBackupReplicationAccess(context.Background(), request, expected)
			if err != nil || baselineCalls != len(probes) {
				t.Fatal("baseline", err, baselineCalls)
			}
			identity, _ := identityReaderFixture(t, user, project, 200)
			c.googleIdentity = identity
			c.reuseIdentities()
			base := identity.base
			calls := 0
			identity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return base.RoundTrip(req)
				}
				index := calls % len(probes)
				calls++
				if calls > 16 {
					t.Fatal("unexpected retry")
				}
				var input struct {
					Tuple googleProjectIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != probes[index].Principal || input.Tuple.Resource != probes[index].Resource || input.Tuple.Permission != probes[index].Permission {
					t.Fatal("matrix order/scope changed")
				}
				raw := provider[index]
				if mode == "late unknown" && index == 7 {
					raw = strings.ReplaceAll(raw, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
				}
				if mode == "late unexpected grant" && index == 7 {
					raw = strings.ReplaceAll(strings.ReplaceAll(raw, "ALLOW_ACCESS_STATE_NOT_GRANTED", "ALLOW_ACCESS_STATE_GRANTED"), "CANNOT_ACCESS", "CAN_ACCESS")
				}
				if mode == "drift" && calls == 16 {
					raw = strings.ReplaceAll(raw, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_NOT_ENFORCED")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			if mode == "wrong project" {
				reader.common.projectNumber = "987654321"
			}
			before := len(commandLog(t, sdk))
			got, err := reader.readBackupReplicationAccess(context.Background(), request, expected)
			if mode == "enabled" || mode == "disabled" || mode == "drift" {
				if err != nil || got != want {
					t.Fatal("ordered matrix hash changed", err)
				}
				second, err := reader.readBackupReplicationAccess(context.Background(), request, expected)
				if err != nil || calls != 16 || (mode != "drift" && second != want) || (mode == "drift" && second == want) {
					t.Fatal("fresh matrix observations lost", err, calls)
				}
			} else if err == nil || got != "" {
				t.Fatal("partial matrix accepted")
			}
			if mode == "wrong project" && calls != 0 {
				t.Fatal("wrong project dispatched")
			}
			for _, line := range commandLog(t, sdk)[before:] {
				if strings.Contains(line, "sdk-replication-iam") {
					t.Fatal("legacy fallback")
				}
			}
		})
	}
}

// Explicit read-only compatibility probe: evaluate the supplied control-plane
// permission twice, without changing a job or minting a service-account token.
func TestGoogleReplicationIAMInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_REPLICATION_IAM_TARGET")
	if path == "" {
		t.Skip("explicit read-only target not configured")
	}
	raw, err := os.ReadFile(path)
	var input struct {
		Target        sdkReplicationIAMTarget `json:"target"`
		ProjectNumber string                  `json:"projectNumber"`
	}
	if err != nil || len(raw) > 64<<10 || decodeVersionJSON(raw, &input) != nil || !input.Target.valid() || input.ProjectNumber == "" {
		t.Fatal("invalid target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	first, err := r.replicationIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil {
		t.Fatal("first observation", err)
	}
	second, err := r.replicationIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil || string(first) != string(second) {
		t.Fatal("replication observation changed", err)
	}
	if _, err := parseIAMDecision(second, input.Target.Principal, input.Target.Resource, input.Target.Permission); err != nil {
		t.Fatal("invalid observation", err)
	}
	t.Log("two canonical replication permission observations agree; no job changes or token minting")
}
