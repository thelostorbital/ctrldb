// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func deploymentIdentityReaderFixture(t *testing.T, account string, service http.RoundTripper) *googleIdentityReader {
	t.Helper()
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", account), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "iam.googleapis.com" {
			return service.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	return r
}

func TestGoogleDeploymentIdentityPreservesIncarnationAndCanonicalProof(t *testing.T) {
	var baseline string
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "late numeric ID", "late etag", "late OAuth ID", "late description", "disabled", "malformed", "empty", "null", "duplicate", "unknown", "forbidden", "late key", "key denied", "key malformed", "late binding", "late policy etag", "policy denied", "policy malformed"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				target, raw := identityTargetFixture(t)
				original, err := parseProvisionedIdentity(raw, target)
				if err != nil {
					t.Fatal(err)
				}
				first, second := string(raw), string(raw)
				switch fault {
				case "late numeric ID":
					second = strings.Replace(second, `"uniqueId":"6001"`, `"uniqueId":"6999"`, 1)
				case "late etag":
					second = strings.Replace(second, `"etag":"AQAB"`, `"etag":"ACAB"`, 1)
				case "late OAuth ID":
					second = strings.Replace(second, `"oauth2ClientId":"6001"`, `"oauth2ClientId":"6999"`, 1)
				case "late description":
					second = strings.Replace(second, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
				case "disabled":
					first = strings.Replace(first, `"disabled":false`, `"disabled":true`, 1)
				case "malformed":
					first = `{`
				case "empty":
					first = ""
				case "null":
					first = `null`
				case "duplicate":
					first = strings.Replace(first, `"etag":`, `"etag":"ACAB","etag":`, 1)
				case "unknown":
					first = strings.Replace(first, `"etag":`, `"unexpected":true,"etag":`, 1)
				}
				calls, keyCalls, policyCalls := 0, 0, 0
				reader := deploymentIdentityReaderFixture(t, target.Account, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
						policyCalls++
						if calls == 0 || keyCalls == 0 || req.Method != "POST" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/6001:getIamPolicy" || req.URL.Query().Get("fields") != "bindings,etag,version" || req.URL.Query().Get("options.requestedPolicyVersion") != "3" {
							t.Fatal("unbound or premature policy read")
						}
						body, code := `{"etag":"ACAB"}`, 200
						if fault == "late binding" && policyCalls > 1 {
							body = `{"etag":"ACAB","bindings":[{"role":"roles/viewer","members":["user:other@example.com"]}]}`
						}
						if fault == "late policy etag" && policyCalls > 1 {
							body = `{"etag":"AQAB"}`
						}
						if fault == "policy denied" {
							body, code = `{"error":{"message":"sensitive detail"}}`, 403
						}
						if fault == "policy malformed" {
							body = `{`
						}
						return inheritedRoleHTTPResponse(req, body, code), nil
					}
					if strings.HasSuffix(req.URL.Path, "/keys") {
						keyCalls++
						if calls == 0 || req.URL.Path != "/v1/projects/example-project/serviceAccounts/6001/keys" || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || req.URL.Query().Get("fields") != "keys(name,keyType)" {
							t.Fatal("unbound or premature key read")
						}
						body, code := `{}`, 200
						if fault == "late key" && keyCalls > 1 {
							body = `{"keys":[{"name":"projects/example-project/serviceAccounts/6001/keys/foreign","keyType":"USER_MANAGED"}]}`
						}
						if fault == "key denied" {
							body, code = `{"error":{"message":"sensitive provider detail"}}`, 403
						}
						if fault == "key malformed" {
							body = `{"keys":null}`
						}
						return inheritedRoleHTTPResponse(req, body, code), nil
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/6001" || req.URL.Query().Get("fields") != "email,name,projectId,uniqueId,disabled,etag,displayName,description,oauth2ClientId" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("numeric incarnation request changed")
					}
					body, code := first, 200
					if calls > 1 {
						body = second
					}
					if fault == "forbidden" {
						body, code = `{"error":{"message":"sensitive provider detail"}}`, 403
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
				c.reuseIdentities()
				key := "iam_service-accounts_describe_6001"
				code := 0
				if fault == "forbidden" {
					code = 23
				}
				scriptResponse(t, sdk, key, first, code)
				if code == 0 {
					scriptResponseSequence(t, sdk, key, first, second)
				}
				scriptResponse(t, sdk, "iam_service-accounts_keys_list", `[]`, 0)
				if fault == "late key" {
					scriptResponseSequence(t, sdk, "iam_service-accounts_keys_list", `[]`, `[{"name":"projects/example-project/serviceAccounts/6001/keys/foreign","keyType":"USER_MANAGED"}]`)
				}
				if fault == "key denied" {
					scriptResponse(t, sdk, "iam_service-accounts_keys_list", `denied`, 23)
				}
				if fault == "key malformed" {
					scriptResponse(t, sdk, "iam_service-accounts_keys_list", `null`, 0)
				}
				scriptResponse(t, sdk, "iam_service-accounts_get-iam-policy_6001", `{"etag":"ACAB"}`, 0)
				if fault == "late binding" {
					scriptResponseSequence(t, sdk, "iam_service-accounts_get-iam-policy_6001", `{"etag":"ACAB"}`, `{"etag":"ACAB","bindings":[{"role":"roles/viewer","members":["user:other@example.com"]}]}`)
				}
				if fault == "late policy etag" {
					scriptResponseSequence(t, sdk, "iam_service-accounts_get-iam-policy_6001", `{"etag":"ACAB"}`, `{"etag":"AQAB"}`)
				}
				if fault == "policy denied" {
					scriptResponse(t, sdk, "iam_service-accounts_get-iam-policy_6001", `denied`, 23)
				}
				if fault == "policy malformed" {
					scriptResponse(t, sdk, "iam_service-accounts_get-iam-policy_6001", `{`, 0)
				}

				p := &approvedPrivateNetwork{until: fixedClock().Add(time.Minute), owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}, storage: approvedDeploymentStorage{gate: &approvedDeploymentStorageGate{guard: deploymentDeletionGuardRequest{ProjectNumber: "123456789"}}}}}
				proof, err := p.readIdentityIncarnation(context.Background(), target, original)
				if (err == nil) != (fault == "none") || (err != nil && len(proof) != 0) {
					t.Fatal("incarnation decision changed", err)
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if fault == "none" {
					if !native {
						baseline = string(proof)
					} else if string(proof) != baseline {
						t.Fatal("canonical proof changed")
					}
				}
				want := 1
				if fault == "none" || strings.HasPrefix(fault, "late ") {
					want = 2
				}
				if fault == "forbidden" {
					want = identitySettleAttempts
				}
				if native {
					if calls != want || strings.Contains(log, "iam service-accounts describe 6001") {
						t.Fatal("read count/fallback", calls, want)
					}
				} else if strings.Count(log, "iam service-accounts describe 6001") != want {
					t.Fatal("legacy freshness changed")
				}
				if (want == 1 && !strings.HasPrefix(fault, "key ") && !strings.HasPrefix(fault, "policy ")) || fault == "forbidden" {
					if strings.Contains(log, "iam service-accounts keys list") || strings.Contains(log, "iam service-accounts get-iam-policy") {
						t.Fatal("keys/policy read before identity validation")
					}
				}
				if native {
					if strings.Contains(log, "iam service-accounts keys list") {
						t.Fatal("legacy key fallback")
					}
					wantKeys := 0
					switch {
					case fault == "none" || fault == "late key" || fault == "late binding" || fault == "late policy etag":
						wantKeys = 2
					case strings.HasPrefix(fault, "late ") || fault == "key malformed" || strings.HasPrefix(fault, "policy "):
						wantKeys = 1
					case fault == "key denied":
						wantKeys = identitySettleAttempts
					}
					if keyCalls != wantKeys {
						t.Fatal("key count/order changed", keyCalls, wantKeys)
					}
				}
				wantPolicy := 0
				switch fault {
				case "none", "late binding", "late policy etag":
					wantPolicy = 2
				case "late numeric ID", "late etag", "late OAuth ID", "late description", "late key", "policy malformed":
					wantPolicy = 1
				case "policy denied":
					wantPolicy = identitySettleAttempts
				}
				if native {
					if policyCalls != wantPolicy || strings.Contains(log, "iam service-accounts get-iam-policy") {
						t.Fatal("policy count/fallback", policyCalls, wantPolicy)
					}
				} else if strings.Count(log, "iam service-accounts get-iam-policy") != wantPolicy {
					t.Fatal("legacy policy freshness")
				}
				for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
					if strings.Contains(log, verb) {
						t.Fatal("observation mutated resources")
					}
				}
			})
		}
	}
}

func TestGoogleDeploymentIdentitySettlingAndBounds(t *testing.T) {
	for _, fault := range []string{"eventual", "exhausted", "no time", "canceled", "deadline", "oversize", "principal", "project number", "selector"} {
		t.Run(fault, func(t *testing.T) {
			_, raw := identityTargetFixture(t)
			calls := 0
			reader := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if fault == "oversize" {
					return inheritedRoleHTTPResponse(req, strings.Repeat(" ", readStdoutLimit+1), 200), nil
				}
				if fault != "eventual" || calls < 3 {
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive provider detail"}}`, 503), nil
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			}))
			now := time.Now().UTC()
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id, until := "6001", now.Add(time.Minute)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := identitySettleAttempts
			switch fault {
			case "eventual":
				want = 3
			case "no time":
				until = now.Add(identitySettleDelay / 2)
				want = 1
			case "canceled":
				cancel()
				want = 0
			case "deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
				want = 1
			case "principal":
				common.account = "other@example.com"
				want = 0
			case "project number":
				common.projectNumber = "987654321"
				want = 0
			case "selector":
				id = "ctrldb-example-host@example-project.iam.gserviceaccount.com"
				want = 0
			}
			got, err := c.readDeploymentIdentityDocument(ctx, common, id, until)
			if calls != want || (err == nil) != (fault == "eventual") || (err != nil && len(got) != 0) || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("settling/bounds changed", calls, want, err)
			}
			if err == nil && string(got) != string(raw) {
				t.Fatal("raw metadata changed")
			}
		})
	}
}

func TestGoogleDeploymentIdentityCapability(t *testing.T) {
	target := googleDeploymentIdentityTarget{ancestryIdentity(), "6001"}
	for _, fault := range []string{"method", "host", "wildcard", "numeric ID", "fields", "malformed query", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/"+target.name(), nil)
			q := req.URL.Query()
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			q.Set("fields", googleDeploymentIdentityProjection)
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "wildcard":
				req.URL.Path = "/v1/projects/-/serviceAccounts/6001"
			case "numeric ID":
				req.URL.Path = "/v1/projects/example-project/serviceAccounts/6002"
			case "fields":
				q.Set("fields", "*")
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "conditional":
				req.Header.Set("If-None-Match", "stale")
			}
			req.URL.RawQuery = q.Encode()
			if fault == "malformed query" {
				req.URL.RawQuery += "&%zz"
			}
			guard := googleDeploymentIdentityHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleDeploymentIdentityInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit ADC required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	accounts, err := (&IAMClient{googleIdentity: r, commandTimeout: iamMaxCommandTimeout}).listServiceAccounts(ctx, common)
	if err != nil {
		t.Fatal("scoped account inventory", err)
	}
	names := make([]string, 0, len(accounts))
	for name := range accounts {
		if strings.HasPrefix(name, "ctrldb-") && strings.HasSuffix(name, "@"+common.project+".iam.gserviceaccount.com") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no scoped CtrlDB account available")
	}
	email := names[0]
	metadata, err := r.iamAccountDocument(ctx, googleIAMAccountTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, email})
	if err != nil {
		t.Fatal("scoped original account", err)
	}
	original, err := iamParseServiceAccount(metadata, common.project, email)
	if err != nil || original.UniqueID != accounts[email] {
		t.Fatal("original numeric account", err)
	}
	c := &ReadClient{googleIdentity: r, commandTimeout: 30 * time.Second, clock: time.Now}
	for i := 0; i < 2; i++ {
		raw, err := c.readDeploymentIdentityDocument(ctx, common, original.UniqueID, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal("numeric metadata", err)
		}
		var got provisionedIdentityWire
		if decodeNetworkProviderJSON(raw, &got) != nil || !backupAuditExactJSON(raw, "email name projectId uniqueId disabled etag displayName description oauth2ClientId") || got.IAMServiceAccountObservation != original {
			t.Fatal("numeric identity drift")
		}
	}
}
