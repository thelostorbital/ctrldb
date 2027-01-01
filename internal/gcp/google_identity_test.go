// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type identityRoundTripFunc func(*http.Request) (*http.Response, error)

func (f identityRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const identityADCFixture = `{"type":"authorized_user","client_id":"fictional-client","client_secret":"fictional-secret","refresh_token":"fictional-refresh","quota_project_id":"example-project"}`
const identityUserFixture = `{"email":"operator@example.com","verified_email":true}`
const identityProjectFixture = `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`

func identityReaderFixture(t *testing.T, user, project string, status int) (*googleIdentityReader, *[3]int) {
	t.Helper()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")
	filename := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(filename, []byte(identityADCFixture), 0600); err != nil {
		t.Fatal(err)
	}
	counts := new([3]int)
	var mu sync.Mutex
	base := identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		body, code := "", http.StatusOK
		switch r.URL.Host {
		case "oauth2.googleapis.com":
			counts[0]++
			if r.Method != "POST" || r.URL.Path != "/token" {
				t.Fatal("unexpected token request")
			}
			raw, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(raw), "refresh_token=fictional-refresh") {
				t.Fatal("wrong refresh request")
			}
			body = `{"access_token":"fictional-access","token_type":"Bearer","expires_in":3600}`
		case "www.googleapis.com":
			counts[1]++
			if r.Header.Get("X-Goog-User-Project") != "" {
				t.Fatal("OAuth request carries Cloud quota")
			}
			if r.Header.Get("Authorization") != "Bearer fictional-access" || r.URL.Query().Get("fields") != "email,verified_email" {
				t.Fatal("incorrect identity request")
			}
			body = user
		case "cloudresourcemanager.googleapis.com":
			counts[2]++
			if r.Header.Get("X-Goog-User-Project") != "example-project" || r.URL.Path != "/v1/projects/example-project" || r.Header.Get("Authorization") != "Bearer fictional-access" {
				t.Fatal("incorrect project request")
			}
			if r.URL.Query().Get("fields") != "projectId,projectNumber,lifecycleState" {
				t.Fatal("incorrect project projection")
			}
			body, code = project, status
		default:
			t.Fatal("unexpected network destination")
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	return &googleIdentityReader{filename: filename, base: base, closeIdle: func() {}}, counts
}

func TestGoogleIdentityReadsFreshEvidenceAndReusesOnlyToken(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	for range 2 {
		got, err := r.Read(context.Background(), target)
		if err != nil || got.Account != target.Account || got.ProjectNumber != target.ProjectNumber || got.Project != target.Project {
			t.Fatalf("identity read failed: %v", err)
		}
	}
	if *counts != [3]int{1, 2, 2} {
		t.Fatalf("unexpected dispatch counts: %v", *counts)
	}
}

func TestGoogleIdentityRejectsProviderDriftAndMalformedEvidence(t *testing.T) {
	cases := []struct {
		name, user, project string
		status              int
		projectCalls        int
	}{
		{"wrong-human", strings.ReplaceAll(identityUserFixture, "operator@", "other@"), identityProjectFixture, 200, 0},
		{"unverified", strings.ReplaceAll(identityUserFixture, "true", "false"), identityProjectFixture, 200, 0},
		{"missing-verification", `{"email":"operator@example.com"}`, identityProjectFixture, 200, 0},
		{"duplicate-user", `{"email":"operator@example.com","email":"operator@example.com","verified_email":true}`, identityProjectFixture, 200, 0},
		{"unknown-user-field", `{"email":"operator@example.com","verified_email":true,"extra":1}`, identityProjectFixture, 200, 0},
		{"wrong-project", identityUserFixture, strings.ReplaceAll(identityProjectFixture, "example-project", "another-project"), 200, 1},
		{"inactive", identityUserFixture, strings.ReplaceAll(identityProjectFixture, "ACTIVE", "DELETE_REQUESTED"), 200, 1},
		{"noncanonical-number", identityUserFixture, strings.ReplaceAll(identityProjectFixture, "123456789", "0123456789"), 200, 1},
		{"changed-incarnation", identityUserFixture, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200, 1},
		{"missing-number", identityUserFixture, `{"projectId":"example-project","lifecycleState":"ACTIVE"}`, 200, 1},
		{"oversized", identityUserFixture, strings.Repeat("x", googleIdentityLimit+1), 200, 1},
		{"denied", identityUserFixture, `{"error":{"message":"sensitive-provider-detail"}}`, 403, 1},
		{"absent", identityUserFixture, `{"error":{"message":"sensitive-provider-detail"}}`, 404, 1},
		{"quota-no-retry", identityUserFixture, `{"error":{"message":"sensitive-provider-detail"}}`, 429, 1},
		{"transient-no-retry", identityUserFixture, `{"error":{"message":"sensitive-provider-detail"}}`, 503, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, counts := identityReaderFixture(t, c.user, c.project, c.status)
			got, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if !errors.Is(err, ErrReadRejected) || got != (googleProjectIdentity{}) {
				t.Fatal("invalid evidence accepted")
			}
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "fictional") {
				t.Fatal("provider details leaked")
			}
			if counts[2] != c.projectCalls {
				t.Fatalf("unexpected project dispatch count: %v", *counts)
			}
		})
	}
}

func TestGoogleIdentityRejectsAmbiguousCredentialsBeforeNetwork(t *testing.T) {
	for _, variant := range []string{"quota", "account", "impersonation", "unknown", "duplicate", "ambient", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			raw := identityADCFixture
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch variant {
			case "quota":
				raw = strings.ReplaceAll(raw, "example-project", "other-project")
			case "account":
				raw = strings.Replace(raw, `"type":`, `"account":"other@example.com","type":`, 1)
			case "impersonation":
				raw = strings.Replace(raw, `"type":`, `"service_account_impersonation_url":"https://example.invalid","type":`, 1)
			case "unknown":
				raw = strings.Replace(raw, `"type":`, `"unexpected":true,"type":`, 1)
			case "duplicate":
				raw = strings.Replace(raw, `"type":`, `"type":"authorized_user","type":`, 1)
			case "ambient":
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/fictional/other.json")
			case "canceled":
				cancel()
			}
			if err := os.WriteFile(r.filename, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Read(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}); err == nil {
				t.Fatal("invalid credentials accepted")
			}
			if *counts != [3]int{} {
				t.Fatal("network request preceded credential validation")
			}
		})
	}
}

func TestGoogleIdentityConcurrentReads(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}); err != nil {
				t.Errorf("concurrent read: %v", err)
			}
		})
	}
	wg.Wait()
	if counts[1] != 8 || counts[2] != 8 {
		t.Fatalf("missing fresh reads: %v", *counts)
	}
}

func TestGoogleIdentityCancellationDuringRefresh(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	started := make(chan struct{})
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		close(started)
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := r.Read(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("refresh did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled refresh accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop read")
	}
	if *counts != [3]int{} {
		t.Fatal("API read followed canceled refresh")
	}
}

func TestGoogleIdentityTransportRejectsAlternateEndpoints(t *testing.T) {
	calls := 0
	base := identityRoundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("must not dispatch") })
	for _, endpoint := range []string{"http://www.googleapis.com/oauth2/v2/userinfo", "https://example.invalid/oauth2/v2/userinfo", "https://www.googleapis.com:443/oauth2/v2/userinfo", "https://www.googleapis.com/oauth2/v2/other", "https://user@www.googleapis.com/oauth2/v2/userinfo", "https://www.googleapis.com/oauth2/v2/userinfo#fragment"} {
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (googleIdentityHTTP{base: base, kind: "identity"}).RoundTrip(req); err == nil {
			t.Fatal("alternate endpoint accepted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid request dispatched")
	}
}

func TestGoogleIdentityOfficialClientsOverHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var tokens, identities, projects atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch req.Host {
				case "oauth2.googleapis.com":
					tokens.Add(1)
					if req.Method != "POST" || req.URL.Path != "/token" {
						t.Error("invalid token route")
						w.WriteHeader(400)
						return
					}
					_, _ = io.WriteString(w, `{"access_token":"fictional-access","token_type":"Bearer","expires_in":3600}`)
				case "www.googleapis.com":
					identities.Add(1)
					if req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "" {
						t.Error("invalid identity headers")
						w.WriteHeader(400)
						return
					}
					if mode == "redirect" {
						w.Header().Set("Location", "https://example.invalid/credentials")
						w.WriteHeader(302)
						return
					}
					_, _ = io.WriteString(w, identityUserFixture)
				case "cloudresourcemanager.googleapis.com":
					projects.Add(1)
					if req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Error("invalid project headers")
						w.WriteHeader(400)
						return
					}
					if mode == "deadline" {
						<-req.Context().Done()
						return
					}
					_, _ = io.WriteString(w, identityProjectFixture)
				default:
					t.Error("unexpected destination")
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base, r.closeIdle = transport, transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := r.Read(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || got.ProjectNumber != "123456789" {
					t.Fatalf("HTTPS read: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid HTTPS response accepted")
			}
			wantProjects := int32(1)
			if mode == "redirect" {
				wantProjects = 0
			}
			if tokens.Load() != 1 || identities.Load() != 1 || projects.Load() != wantProjects {
				t.Fatal("unexpected HTTPS replay or missing call")
			}
		})
	}
}

func TestGoogleIdentitySnapshotPreservesEvidenceAndReuse(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _ := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context) {
		t.Helper()
		got, err := c.readSDKIdentity(ctx, common)
		if err != nil || got != common {
			t.Fatalf("canonical identity rejected: %v", err)
		}
	}
	check(context.Background())
	check(context.Background())
	if *counts != [3]int{1, 2, 2} {
		t.Fatal("ordinary identity calls did not read fresh evidence")
	}
	c.reuseIdentities()
	check(context.Background())
	check(context.Background())
	if *counts != [3]int{1, 3, 3} {
		t.Fatal("operation identity reuse changed")
	}
	check(withFreshReads(context.Background()))
	if *counts != [3]int{1, 4, 4} {
		t.Fatal("fresh context reused stale identity")
	}
	noteProviderMutation("iam")
	check(context.Background())
	if *counts != [3]int{1, 5, 5} {
		t.Fatal("identity survived relevant mutation")
	}
	common.projectNumber = "987654321"
	if _, err := c.readSDKIdentity(withFreshReads(context.Background()), common); err == nil {
		t.Fatal("changed project incarnation accepted")
	}
}

func TestGoogleIdentitySnapshotNeverFallsBackAfterFailure(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, `{"error":{"message":"synthetic"}}`, 403)
	c, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	target := sdkIdentitySnapshotTarget{Account: "operator@example.com", Project: "example-project"}
	for range 2 {
		if _, err := c.identitySnapshot(context.Background(), target); err == nil {
			t.Fatal("failed identity read accepted")
		}
	}
	if *counts != [3]int{1, 2, 2} {
		t.Fatal("failure cached or API retried")
	}
	if len(c.identities.entries) != 0 {
		t.Fatal("failure entered identity cache")
	}
	log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if strings.Contains(string(log), "sdk-identity") {
		t.Fatal("failed Go identity read dispatched the legacy API path")
	}
}

// Optional provider compatibility check: explicit disposable/authorized target
// only. This test performs identity and project reads and cannot mutate cloud
// resources. It never prints credentials or target identifiers.
func TestGoogleIdentityInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit Google ADC compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.Account == "" || target.Project == "" || target.ProjectNumber == "" {
		t.Fatal("live target must include principal, project and numeric identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	got, err := newGoogleIdentityReader(filename).Read(ctx, target)
	if err != nil || got != googleProjectIdentity(target) {
		t.Fatal("official Google identity compatibility check failed")
	}
}

func googleSnapshotClientFixture(t *testing.T, r *googleIdentityReader) (*ReadClient, string) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 5*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	installIdentitySnapshotSDK(t, c, sdk, "failure")
	c.googleIdentity = r
	return c, sdk
}

func TestGoogleIdentityReadClientUsesSelectedGoBoundary(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project"}
	got, err := c.readIdentity(context.Background(), common)
	if err != nil || got.projectNumber != "123456789" {
		t.Fatalf("read client identity: %v", err)
	}
	if *counts != [3]int{1, 1, 1} {
		t.Fatal("read client bypassed Go identity reads")
	}
	log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if strings.Contains(string(log), "sdk-identity") {
		t.Fatal("legacy identity API path dispatched")
	}
}

// Identity snapshots use official clients only: an unsupported local Cloud
// SDK is never consulted, and the envelope records no SDK version.
func TestGoogleIdentitySnapshotIgnoresLocalSDK(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, sdk := googleSnapshotClientFixture(t, r)
	scriptResponse(t, sdk, "info", `{"basic":{"python_location":"/nonexistent/python","version":"1.0.0"},"installation":{"sdk_root":"/nonexistent"}}`, 0)
	result, err := c.googleIdentitySnapshot(context.Background(), sdkIdentitySnapshotTarget{Account: "operator@example.com", Project: "example-project"})
	if err != nil {
		t.Fatal("identity snapshot consulted the local SDK", err)
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(result.Stdout, &envelope) != nil || len(envelope) != 3 || envelope["version"] != nil {
		t.Fatal("identity envelope carries an SDK version")
	}
	if *counts != [3]int{1, 1, 1} {
		t.Fatal("unexpected identity API calls")
	}
	log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if strings.Contains("\n"+string(log), "\ninfo ") {
		t.Fatal("identity snapshot ran gcloud info")
	}
}

// A provider answer that rejects the selected identity is an identity
// failure; transport failures and cancellation remain process failures.
func TestReadIdentityFailureKinds(t *testing.T) {
	common := commandContext{account: "operator@example.com", project: "example-project"}
	for _, fault := range []string{"foreign account", "foreign quota project", "project denied", "transport", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user, project, status := identityUserFixture, identityProjectFixture, 200
			want := ReadFailureIdentity
			switch fault {
			case "foreign account":
				user = `{"email":"foreign@example.com","verified_email":true}`
			case "project denied":
				project, status = `{"error":{"message":"synthetic"}}`, 403
			case "transport", "canceled":
				want = ReadFailureProcess
			}
			r, _ := identityReaderFixture(t, user, project, status)
			if fault == "transport" {
				r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("synthetic transport failure") })
			}
			c, _ := googleSnapshotClientFixture(t, r)
			if fault == "foreign quota project" {
				if err := os.WriteFile(r.filename, []byte(strings.ReplaceAll(identityADCFixture, "example-project", "other-project")), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			_, err := c.readIdentity(ctx, common)
			var failure *ReadError
			if !errors.As(err, &failure) || failure.kind != want || failure.source != schemaIdentity {
				t.Fatalf("%s reported %v, want kind %v", fault, err, want)
			}
			if (failure.processReason == quotaProjectMismatch) != (fault == "foreign quota project") || strings.Contains(err.Error(), "other-project") {
				t.Fatalf("%s explained as %v", fault, err)
			}
		})
	}
}

// Decision D7: the reader serves an identity it verified for the same target
// and credential object for up to identityReuseWindow, until any identity,
// IAM or transfer mutation; with reuse disabled every read observes again.
func TestGoogleIdentityReaderReusesVerifiedIdentityWithinWindow(t *testing.T) {
	withIdentityReuse(t)
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	read := func() {
		t.Helper()
		if got, err := r.Read(context.Background(), target); err != nil || got.ProjectNumber != "123456789" {
			t.Fatal("verified identity refused", err)
		}
	}
	read()
	first := *counts
	read()
	if *counts != first {
		t.Fatal("identity verified moments ago was read again", first, *counts)
	}
	noteProviderMutation("identity")
	read()
	if counts[1] != first[1]+1 || counts[2] != first[2]+1 {
		t.Fatal("identity survived an identity mutation", first, *counts)
	}
	other := target
	other.ProjectNumber = ""
	before := *counts
	if _, err := r.Read(context.Background(), other); err != nil || counts[1] != before[1]+1 {
		t.Fatal("identity reused for a different target", err)
	}
	identityReuseDisabled.Store(true)
	before = *counts
	read()
	if counts[1] != before[1]+1 {
		t.Fatal("disabled reuse served a cached identity")
	}
}
