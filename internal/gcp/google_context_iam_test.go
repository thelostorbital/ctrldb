// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

	"google.golang.org/api/googleapi"
)

func googleContextTarget() sdkIAMContextTarget {
	return sdkIAMContextTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{
		Principal: "operator@example.com", Permission: "storage.objects.get", FullResourceName: "//storage.googleapis.com/projects/_/buckets/example-backup", ResourceName: "projects/_/buckets/example-backup/objects/backup/example", ResourceService: "storage.googleapis.com", ResourceType: "storage.googleapis.com/Object",
	}}
}
func googleContextProvider(t *testing.T, target sdkIAMContextTarget, overall, allow, deny, pab string) string {
	t.Helper()
	p := target.Probe
	raw, err := json.Marshal(map[string]any{
		"accessTuple":        map[string]any{"principal": p.Principal, "fullResourceName": p.FullResourceName, "permission": p.Permission, "conditionContext": map[string]any{"resource": map[string]string{"name": p.ResourceName, "service": p.ResourceService, "type": p.ResourceType}}},
		"overallAccessState": overall, "allowPolicyExplanation": map[string]string{"allowAccessState": allow}, "denyPolicyExplanation": map[string]string{"denyAccessState": deny}, "pabPolicyExplanation": map[string]string{"principalAccessBoundaryAccessState": pab},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
func fastGoogleContextQuota(t *testing.T) {
	t.Helper()
	original := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Second, limit: 1000}
	t.Cleanup(func() { sharedTroubleshooterPacer = original })
}
func googleContextFixture(t *testing.T, target sdkIAMContextTarget, raw string, statuses ...int) (*googleIdentityReader, *atomic.Int32) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(atomic.Int32)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		n := int(calls.Add(1)) - 1
		if n >= len(statuses) {
			t.Fatal("unexpected IAM replay")
		}
		if req.Method != "POST" || req.URL.Path != "/v3beta/iam:troubleshoot" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != target.Project {
			t.Fatal("wrong IAM identity or dispatch")
		}
		var input struct {
			Tuple googleContextIAMTuple `json:"accessTuple"`
		}
		if json.NewDecoder(req.Body).Decode(&input) != nil {
			t.Fatal("bad request")
		}
		p := target.Probe
		if input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType {
			t.Fatal("condition tuple changed")
		}
		body := raw
		if statuses[n] != 200 {
			body = `{"error":{"message":"sensitive"}}`
		}
		return &http.Response{StatusCode: statuses[n], Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	return r, calls
}

func TestGoogleContextIAMPreservesDecisionsAndDifferentPrincipal(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, states := range [][4]string{
		{"CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"},
		{"CANNOT_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_DENIED", "PAB_ACCESS_STATE_ALLOWED"},
		{"UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"},
		{"UNKNOWN_CONDITIONAL", "ALLOW_ACCESS_STATE_UNKNOWN_CONDITIONAL", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"},
	} {
		target := googleContextTarget()
		target.Probe.Principal = "application@example-project.iam.gserviceaccount.com"
		raw := googleContextProvider(t, target, states[0], states[1], states[2], states[3])
		r, calls := googleContextFixture(t, target, raw, 200)
		got, err := r.contextIAM(context.Background(), target)
		want := iamContextFixture(t, target, states[0], states[1], states[2], states[3])
		if err != nil || string(got) != want || calls.Load() != 1 {
			t.Fatal("canonical contextual decision changed", err)
		}
	}
}
func TestGoogleContextIAMRejectsIncompleteDriftAndErrors(t *testing.T) {
	fastGoogleContextQuota(t)
	target := googleContextTarget()
	good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	for _, raw := range []string{`null`, `{}`, good + `{}`, strings.Replace(good, `"accessTuple":`, `"accessTuple":{},"accessTuple":`, 1), strings.Replace(good, `"accessTuple":`, `"unknown":true,"accessTuple":`, 1), strings.Replace(good, target.Probe.ResourceName, "projects/_/buckets/foreign/objects/example", 1), strings.Replace(good, target.Probe.Principal, "other@example.com", 1), strings.Replace(good, `"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_ALLOWED"`, `"principalAccessBoundaryAccessState":""`, 1), strings.Replace(good, `"CAN_ACCESS"`, `"UNRECOGNIZED"`, 1), strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := googleContextFixture(t, target, raw, 200)
		got, err := r.contextIAM(context.Background(), target)
		if err == nil || len(got) != 0 || calls.Load() != 1 {
			t.Fatal("partial or changed IAM evidence accepted")
		}
	}
	for _, code := range []int{302, 400, 403, 404, 500, 503} {
		r, calls := googleContextFixture(t, target, good, code)
		got, err := r.contextIAM(context.Background(), target)
		if err == nil || len(got) != 0 || calls.Load() != 1 || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("IAM error hidden, leaked or retried")
		}
	}
}

func TestGoogleContextIAMRejectsProviderFieldAliases(t *testing.T) {
	fastGoogleContextQuota(t)
	target := googleContextTarget()
	good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	for _, key := range strings.Fields("accessTuple principal fullResourceName permission conditionContext resource name service type overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
		t.Run(key, func(t *testing.T) {
			original := `"` + key + `":`
			if strings.Count(good, original) != 1 {
				t.Fatal("fixture does not contain exactly one target field")
			}
			alias := `"` + strings.ToUpper(key[:1]) + key[1:] + `":`
			raw := strings.Replace(good, original, alias, 1)
			r, calls := googleContextFixture(t, target, raw, 200)
			got, err := r.contextIAM(context.Background(), target)
			if err == nil || len(got) != 0 || calls.Load() != 1 {
				t.Fatal("field alias accepted or retried", key)
			}
		})
	}
}

func TestGoogleContextIAMRetryBudgetMatchesLegacy(t *testing.T) {
	quota := func(values ...string) error {
		h := make(http.Header)
		if values != nil {
			h["Retry-After"] = values
		}
		return &googleapi.Error{Code: 429, Header: h}
	}
	var budget googleContextIAMRetry
	for _, seconds := range []int{1, 2, 4, 8, 16} {
		delay, ok := budget.delay(quota())
		if !ok || delay != time.Duration(seconds)*time.Second {
			t.Fatal("quota delay changed")
		}
	}
	if _, ok := budget.delay(quota()); ok {
		t.Fatal("retry budget expanded")
	}
	for _, value := range []string{"", "tomorrow", "-1", "1.5", " 7", "７", "120", "32"} {
		b := googleContextIAMRetry{}
		if _, ok := b.delay(quota(value)); ok {
			t.Fatal("invalid Retry-After accepted", value)
		}
	}
	for _, err := range []error{errors.New("sensitive"), &googleapi.Error{Code: 503}, quota("1", "2")} {
		b := googleContextIAMRetry{}
		if _, ok := b.delay(err); ok {
			t.Fatal("unproven quota rejection retried")
		}
	}
	b := googleContextIAMRetry{}
	if d, ok := b.delay(quota("20")); !ok || d != 20*time.Second {
		t.Fatal("provider wait ignored")
	}
	if _, ok := b.delay(quota("20")); ok {
		t.Fatal("total wait exceeded31s")
	}
	b = googleContextIAMRetry{}
	if d, ok := b.delay(quota("00")); !ok || d != time.Second {
		t.Fatal("canonical legacy decimal handling changed")
	}
	// A client timeout repeats the read at once, at most twice, and leaves the
	// quota budget alone.
	timedOut := &url.Error{Op: "Post", URL: "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot", Err: &net.DNSError{IsTimeout: true}}
	b = googleContextIAMRetry{}
	for range troubleshooterTimeoutRetries {
		if d, ok := b.delay(timedOut); !ok || d != 0 {
			t.Fatal("timed-out read not repeated")
		}
	}
	if _, ok := b.delay(timedOut); ok {
		t.Fatal("timeout retries unbounded")
	}
	if d, ok := b.delay(quota()); !ok || d != time.Second {
		t.Fatal("timeouts consumed the quota budget")
	}
	if _, ok := (&googleContextIAMRetry{}).delay(&url.Error{Op: "Post", URL: "https://x", Err: errors.New("reset")}); ok {
		t.Fatal("non-timeout transport failure retried")
	}
}
func TestGoogleContextIAMRetriesOnlyQuotaWithSameTuple(t *testing.T) {
	fastGoogleContextQuota(t)
	target := googleContextTarget()
	good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	r, calls := googleContextFixture(t, target, good, 429, 429, 200)
	started := time.Now()
	got, err := r.contextIAM(context.Background(), target)
	if err != nil || len(got) == 0 || calls.Load() != 3 || time.Since(started) < 3*time.Second {
		t.Fatal("quota retry behavior changed", err, calls.Load())
	}
	// The last permit remains in the shared window, proving the final attempt
	// also participates in pacing after retry waits.
	if len(sharedTroubleshooterPacer.projects[target.Project].issued) == 0 {
		t.Fatal("quota limiter bypassed")
	}
}
func TestGoogleContextIAMCancellationAndPacing(t *testing.T) {
	for _, mode := range []string{"retry", "quota queue", "before request"} {
		t.Run(mode, func(t *testing.T) {
			fastGoogleContextQuota(t)
			target := googleContextTarget()
			good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
			r, calls := googleContextFixture(t, target, good, 429)
			if mode == "quota queue" {
				sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Hour, limit: 1}
				if sharedTroubleshooterPacer.wait(context.Background(), target.Project) != nil {
					t.Fatal("permit setup")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if mode == "before request" {
				cancel()
			}
			raw, err := r.contextIAM(ctx, target)
			want := int32(0)
			if mode == "retry" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls.Load() != want {
				t.Fatal("canceled IAM read dispatched or returned evidence")
			}
		})
	}
}
func TestGoogleContextIAMCallerReuseAndExpectation(t *testing.T) {
	fastGoogleContextQuota(t)
	target := googleContextTarget()
	good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	r, calls := googleContextFixture(t, target, good, 200, 200, 200)
	c, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, request: c.identitySnapshotRequest()}
	probe := backupAccessProbe{Probe: target.Probe, Expectation: backupAccessGranted}
	want, _ := parseBackupAccessDecision([]byte(iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")), target, backupAccessGranted)
	for range 2 {
		got, err := reader.readDecision(context.Background(), probe)
		if err != nil || got != want {
			t.Fatal("caller decision changed", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("IAM reuse lost")
	}
	if _, err := reader.readDecision(withFreshReads(context.Background()), probe); err != nil {
		t.Fatal(err)
	}
	noteProviderMutation("storage")
	if _, err := reader.readDecision(context.Background(), probe); err != nil || calls.Load() != 3 {
		t.Fatal("mutation invalidation changed", err)
	}
	probe.Expectation = backupAccessDenied
	if got, err := reader.readDecision(context.Background(), probe); err == nil || got != (backupAccessDecision{}) {
		t.Fatal("grant became explicit deny")
	}
	if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleContextIAMIdentityAndCredentialContinuity(t *testing.T) {
	for _, fault := range []string{"account", "project", "target", "credentials changed"} {
		t.Run(fault, func(t *testing.T) {
			fastGoogleContextQuota(t)
			target := googleContextTarget()
			good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
			r, calls := googleContextFixture(t, target, good, 200)
			switch fault {
			case "account":
				target.Account = "other@example.com"
			case "project":
				target.ProjectNumber = "987654321"
			case "target":
				target.Probe.ResourceName = "projects/foreign-project"
			case "credentials changed":
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						if e := os.WriteFile(r.filename, []byte(`{}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return response, err
				})
			}
			raw, err := r.contextIAM(context.Background(), target)
			if fault == "credentials changed" {
				if err != nil || len(raw) == 0 || calls.Load() != 1 {
					t.Fatal("credentials reloaded", err)
				}
			} else if err == nil || len(raw) != 0 || calls.Load() != 0 {
				t.Fatal("invalid identity dispatched")
			}
		})
	}
}

func TestGoogleContextIAMHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			fastGoogleContextQuota(t)
			target := googleContextTarget()
			good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if _, err := io.Copy(io.Discard, req.Body); err != nil {
					return
				}
				_ = req.Body.Close()
				calls.Add(1)
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, good)
			}))
			defer server.Close()
			tr := server.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig.ServerName = "127.0.0.1"
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "policytroubleshooter.googleapis.com" {
					return tr.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = tr.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.contextIAM(ctx, target)
			if (err == nil) != (mode == "success") || (err != nil && len(raw) != 0) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary changed", err)
			}
		})
	}
}

func TestGoogleContextIAMCapability(t *testing.T) {
	target := googleContextTarget()
	p := target.Probe
	body, _ := json.Marshal(map[string]any{"accessTuple": map[string]any{"principal": p.Principal, "fullResourceName": p.FullResourceName, "permission": p.Permission, "conditionContext": map[string]any{"resource": map[string]string{"name": p.ResourceName, "service": p.ResourceService, "type": p.ResourceType}}}})
	for _, fault := range []string{"method", "host", "version", "condition", "principal", "permission", "extra field", "query"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			transport := &googleContextIAMHTTP{target: target, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) { calls++; return nil, nil })}
			candidate := bytes.Clone(body)
			switch fault {
			case "condition":
				candidate = bytes.ReplaceAll(candidate, []byte(p.ResourceName), []byte("projects/foreign"))
			case "principal":
				candidate = bytes.ReplaceAll(candidate, []byte(p.Principal), []byte("other@example.com"))
			case "permission":
				candidate = bytes.ReplaceAll(candidate, []byte(p.Permission), []byte("storage.objects.delete"))
			case "extra field":
				candidate = bytes.Replace(candidate, []byte(`"accessTuple":`), []byte(`"unknown":true,"accessTuple":`), 1)
			}
			req, _ := http.NewRequest("POST", "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot", bytes.NewReader(candidate))
			q := req.URL.Query()
			q.Set("fields", googleContextIAMProjection)
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			req.URL.RawQuery = q.Encode()
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "version":
				req.URL.Path = "/v1/iam:troubleshoot"
			case "query":
				req.URL.RawQuery += "&quotaUser=foreign"
			}
			if _, err := transport.RoundTrip(req); err == nil || calls != 0 {
				t.Fatal("forbidden request dispatched")
			}
		})
	}
}

func TestGoogleContextIAMCallerDoesNotCacheOrFallbackAfterFailure(t *testing.T) {
	fastGoogleContextQuota(t)
	target := googleContextTarget()
	r, calls := googleContextFixture(t, target, `{}`, 503, 503)
	c, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, request: c.identitySnapshotRequest()}
	for range 2 {
		if got, err := reader.readDecision(context.Background(), backupAccessProbe{Probe: target.Probe, Expectation: backupAccessGranted}); err == nil || got != (backupAccessDecision{}) {
			t.Fatal("failed provider read became evidence")
		}
	}
	if calls.Load() != 2 || len(c.identities.entries) != 0 || strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
		t.Fatal("failure cached or legacy fallback")
	}
}
