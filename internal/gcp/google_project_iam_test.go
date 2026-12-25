// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func googleProjectIAMResponse(overall, allow, deny, boundary string) string {
	var d projectIAMDecision
	_ = json.Unmarshal([]byte(projectIAMResult(overall, allow, deny, boundary)), &d)
	raw, _ := json.Marshal(map[string]any{
		"accessTuple": d.Tuple, "overallAccessState": d.Overall,
		"allowPolicyExplanation": map[string]string{"allowAccessState": d.Allow},
		"denyPolicyExplanation":  map[string]string{"denyAccessState": d.Deny},
		"pabPolicyExplanation":   map[string]string{"principalAccessBoundaryAccessState": d.Boundary},
	})
	return string(raw)
}
func googleProjectIAMFixture(t *testing.T, pages []string, statuses []int) (*googleIdentityReader, *int) {
	t.Helper()
	prior := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}
	t.Cleanup(func() { sharedTroubleshooterPacer = prior })
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		raw, _ := io.ReadAll(req.Body)
		var input struct {
			Tuple googleProjectIAMTuple `json:"accessTuple"`
		}
		if req.Method != "POST" || req.URL.Path != "/v3beta/iam:troubleshoot" || req.URL.Query().Get("fields") != googleProjectIAMProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || decodeVersionJSON(raw, &input) != nil || input.Tuple.Principal != "operator@example.invalid" || input.Tuple.Resource != "//cloudresourcemanager.googleapis.com/projects/example-project" || input.Tuple.Permission != "compute.networks.create" {
			t.Fatal("unbound v3beta request")
		}
		if i >= len(pages) {
			t.Fatal("unexpected API retry")
		}
		code := 200
		if i < len(statuses) {
			code = statuses[i]
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return r, calls
}

func TestGoogleProjectIAMCanonicalDecisions(t *testing.T) {
	for _, states := range [][4]string{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ENFORCED"},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", "ALLOWED"},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED"},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED"},
		{"UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"},
		{"UNKNOWN_CONDITIONAL", "UNKNOWN_CONDITIONAL", "NOT_DENIED", "ALLOWED"},
	} {
		t.Run(strings.Join(states[:], "/"), func(t *testing.T) {
			r, calls := googleProjectIAMFixture(t, []string{googleProjectIAMResponse(states[0], states[1], states[2], states[3])}, nil)
			raw, err := r.projectIAM(context.Background(), projectIAMFixture(), "123456789")
			want, parseErr := parseProjectIAM([]byte(projectIAMResult(states[0], states[1], states[2], states[3])), projectIAMFixture())
			canonical, _ := json.Marshal(want)
			if err != nil || parseErr != nil || string(raw) != string(canonical) || *calls != 1 {
				t.Fatal("canonical decision changed", err)
			}
		})
	}
}

func TestGoogleProjectIAMRejectsIncompleteAndContradictoryDecisions(t *testing.T) {
	good := googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	for _, raw := range []string{
		`{}`, `null`, good + `{}`, strings.Replace(good, `"pabPolicyExplanation"`, `"unknown"`, 1),
		strings.Replace(good, `"pabPolicyExplanation":{"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_ALLOWED"}`, `"pabPolicyExplanation":null`, 1),
		strings.Replace(good, "operator@example.invalid", "foreign@example.invalid", 1),
		strings.Replace(good, "projects/example-project", "projects/foreign-project", 1),
		strings.Replace(good, "compute.networks.create", "compute.networks.delete", 1),
		strings.Replace(good, `"overallAccessState":`, `"overallAccessState":"CAN_ACCESS","overallAccessState":`, 1),
		googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "DENIED", "ALLOWED"),
		googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"),
		googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "FUTURE"),
		strings.Repeat(" ", readStdoutLimit+1),
	} {
		t.Run("invalid", func(t *testing.T) {
			r, calls := googleProjectIAMFixture(t, []string{raw}, nil)
			got, err := r.projectIAM(context.Background(), projectIAMFixture(), "123456789")
			if err == nil || len(got) != 0 || *calls != 1 {
				t.Fatal("invalid decision accepted", err)
			}
		})
	}
	// A quota refusal is resent after backoff (troubleshootPaced).
	t.Run("quota then granted", func(t *testing.T) {
		r, calls := googleProjectIAMFixture(t, []string{`{"error":{"code":429,"message":"quota"}}`, googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")}, []int{429, 200})
		raw, err := r.projectIAM(context.Background(), projectIAMFixture(), "123456789")
		if err != nil || len(raw) == 0 || *calls != 2 {
			t.Fatal("quota refusal not resent", err, *calls)
		}
	})
	for _, status := range []int{302, 403, 404, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			r, calls := googleProjectIAMFixture(t, []string{`{"error":{"message":"sensitive provider text"}}`}, []int{status})
			raw, err := r.projectIAM(context.Background(), projectIAMFixture(), "123456789")
			if err == nil || len(raw) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("retried/leaked failure", err)
			}
		})
	}
}

func TestGoogleProjectIAMRejectsProviderFieldAliases(t *testing.T) {
	good := googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	for _, key := range strings.Fields("accessTuple principal fullResourceName permission overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
		t.Run(key, func(t *testing.T) {
			original := `"` + key + `":`
			if strings.Count(good, original) != 1 {
				t.Fatal("fixture does not contain exactly one target field")
			}
			alias := `"` + strings.ToUpper(key[:1]) + key[1:] + `":`
			raw := strings.Replace(good, original, alias, 1)
			r, calls := googleProjectIAMFixture(t, []string{raw}, nil)
			got, err := r.projectIAM(context.Background(), projectIAMFixture(), "123456789")
			if err == nil || len(got) != 0 || *calls != 1 {
				t.Fatal("field alias accepted or retried", key)
			}
		})
	}
}

func TestGoogleProjectIAMUsesSharedQuotaAndCancelsWait(t *testing.T) {
	r, calls := googleProjectIAMFixture(t, []string{googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")}, nil)
	saved := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Hour, limit: 1}
	t.Cleanup(func() { sharedTroubleshooterPacer = saved })
	// Another caller holds the project's only permit in this window.
	if err := sharedTroubleshooterPacer.wait(context.Background(), "example-project"); err != nil {
		t.Fatal("first permit", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	raw, err := r.projectIAM(ctx, projectIAMFixture(), "123456789")
	if err == nil || len(raw) != 0 || *calls != 0 || len(sharedTroubleshooterPacer.projects["example-project"].issued) != 1 {
		t.Fatal("quota wait escaped")
	}
}

func TestGoogleProjectIAMIdentityRejectsBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"principal", "number", "canceled", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			r, calls := googleProjectIAMFixture(t, nil, nil)
			target := projectIAMFixture()
			number := "123456789"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "principal":
				target.Account = "other@example.invalid"
			case "number":
				number = "987654321"
			case "canceled":
				cancel()
			case "invalid":
				target.Permission = "invalid"
			}
			raw, err := r.projectIAM(ctx, target, number)
			if err == nil || len(raw) != 0 || *calls != 0 {
				t.Fatal("identity rejection dispatched")
			}
		})
	}
}

func TestGoogleProjectIAMObservationRequiresFreshMatchingPair(t *testing.T) {
	good := googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	unknown := googleProjectIAMResponse("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO")
	for _, fault := range []string{"grant", "unknown", "decision drift", "identity drift", "expired", "second denied"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			pages := []string{good, good}
			status := []int{200, 200}
			switch fault {
			case "unknown":
				pages = []string{unknown, unknown}
			case "decision drift":
				pages[1] = unknown
			case "second denied":
				status[1] = 403
			}
			r, calls := googleProjectIAMFixture(t, pages, status)
			c.googleIdentity = r
			base := r.base
			projectReads := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response, err := base.RoundTrip(req)
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projectReads++
					if fault == "identity drift" && projectReads == 4 {
						_ = response.Body.Close()
						response.Body = io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321")))
					}
				}
				if fault == "expired" && req.URL.Host == "policytroubleshooter.googleapis.com" && *calls == 2 {
					c.clock = func() time.Time { return fixedClock().Add(time.Minute) }
				}
				return response, err
			})
			got, err := c.ObserveProjectIAM(context.Background(), projectIAMFixture())
			if fault == "grant" || fault == "unknown" {
				if err != nil || !got.FreshFor(projectIAMFixture(), fixedClock()) || got.GrantedFor(projectIAMFixture(), fixedClock()) != (fault == "grant") || *calls != 2 || projectReads != 4 {
					t.Fatal("observation contract", err, *calls, projectReads)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("partial/stale observation accepted")
			}
			for _, line := range providerCommandLog(t, sdk) {
				if strings.Contains(line, "projects describe") || strings.Contains(line, "auth list") {
					t.Fatal("legacy API fallback")
				}
			}
		})
	}
}

func TestGoogleProjectIAMHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := googleProjectIAMFixture(t, nil, nil)
			// Replace only the service route; token and identity remain deterministic.
			identity, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				body, _ := io.ReadAll(req.Body)
				var input struct {
					Tuple googleProjectIAMTuple `json:"accessTuple"`
				}
				if req.Method != "POST" || req.URL.Path != "/v3beta/iam:troubleshoot" || req.Host != "policytroubleshooter.googleapis.com" || req.Header.Get("Authorization") != "Bearer fictional-access" || decodeVersionJSON(body, &input) != nil || input.Tuple.Principal != "operator@example.invalid" {
					t.Error("unsafe HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, googleProjectIAMResponse("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"))
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "policytroubleshooter.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return identity.base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.projectIAM(ctx, projectIAMFixture(), "123456789")
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal(err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/deadline accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("retry or lost deadline")
			}
		})
	}
}

func TestGoogleProjectIAMInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := ProjectIAMRequest{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), Permission: "resourcemanager.projects.get"}
	number := os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")
	if number == "" || !target.valid() {
		t.Fatal("explicit identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	var prior projectIAMDecision
	for i := 0; i < 2; i++ {
		raw, err := r.projectIAM(ctx, target, number)
		if err != nil {
			t.Fatal("live v3beta evaluation failed", err)
		}
		decision, err := parseProjectIAM(raw, target)
		if err != nil {
			t.Fatal("live decision invalid")
		}
		if i > 0 && decision != prior {
			t.Fatal("live decision changed")
		}
		prior = decision
	}
	// Unknown/denied remain valid observations; this test never treats them as grants.
}

func TestGoogleProjectIAMTransportRejectsAdditionalCapabilities(t *testing.T) {
	goodURL := "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot?alt=json&prettyPrint=false&fields=" + url.QueryEscape(googleProjectIAMProjection)
	body := `{"accessTuple":{"principal":"operator@example.invalid","fullResourceName":"//cloudresourcemanager.googleapis.com/projects/example-project","permission":"compute.networks.create"}}`
	for _, fault := range []string{"method", "host", "version", "action", "principal", "resource", "permission", "condition", "query"} {
		t.Run(fault, func(t *testing.T) {
			endpoint, method, input := goodURL, "POST", body
			switch fault {
			case "method":
				method = "GET"
			case "host":
				endpoint = strings.ReplaceAll(endpoint, "policytroubleshooter.googleapis.com", "other.invalid")
			case "version":
				endpoint = strings.ReplaceAll(endpoint, "v3beta", "v3")
			case "action":
				endpoint = strings.ReplaceAll(endpoint, "iam:troubleshoot", "iam:troubleshootError")
			case "principal":
				input = strings.ReplaceAll(input, "operator@", "foreign@")
			case "resource":
				input = strings.ReplaceAll(input, "example-project", "foreign-project")
			case "permission":
				input = strings.ReplaceAll(input, "compute.networks.create", "compute.networks.delete")
			case "condition":
				input = strings.Replace(input, `"permission":`, `"conditionContext":{},"permission":`, 1)
			case "query":
				endpoint += "&fields=accessTuple"
			}
			transport := &googleProjectIAMHTTP{target: projectIAMFixture(), base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest(method, endpoint, strings.NewReader(input))
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
