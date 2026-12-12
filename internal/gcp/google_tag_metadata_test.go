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

const googleTagKeyFixture = `{"name":"tagKeys/123","parent":"projects/example-project","shortName":"backup","namespacedName":"example-project/backup","etag":"fictional-etag","createTime":"2026-09-18T00:00:00Z","updateTime":"2026-09-18T00:00:01Z"}`
const googleTagValueFixture = `{"name":"tagValues/456","parent":"tagKeys/123","shortName":"home","namespacedName":"example-project/backup/home","etag":"fictional-etag","createTime":"2026-09-18T00:00:00Z","updateTime":"2026-09-18T00:00:01Z"}`

func tagMetadataFixture(t *testing.T, kind googleTagMetadataKind, body string, code int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v3/tag") {
			return base.RoundTrip(req)
		}
		*calls++
		if *calls > 1 || req.Method != "GET" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.Query().Get("fields") != kind.fields() || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound or retried tag read")
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	return r, calls
}
func tagMetadataTarget(kind googleTagMetadataKind) googleTagMetadataTarget {
	name := "tagKeys/123"
	if kind == googleTagValue {
		name = "tagValues/456"
	}
	return googleTagMetadataTarget{ancestryIdentity(), kind, name}
}
func TestGoogleTagMetadataPreservesStringProjection(t *testing.T) {
	for _, tc := range []struct {
		kind googleTagMetadataKind
		raw  string
	}{{googleTagKey, googleTagKeyFixture}, {googleTagKey, strings.TrimSuffix(googleTagKeyFixture, "}") + `,"purpose":"PURPOSE_UNSPECIFIED","allowedValuesRegex":""}`}, {googleTagValue, googleTagValueFixture}} {
		r, calls := tagMetadataFixture(t, tc.kind, tc.raw, 200)
		raw, e := r.tagMetadata(context.Background(), tagMetadataTarget(tc.kind))
		if e != nil || string(raw) != tc.raw || *calls != 1 {
			t.Fatal("tag evidence changed", e)
		}
	}
}
func TestGoogleTagMetadataRejectsAmbiguousResponseAndErrors(t *testing.T) {
	for _, kind := range []googleTagMetadataKind{googleTagKey, googleTagValue} {
		good := googleTagKeyFixture
		if kind == googleTagValue {
			good = googleTagValueFixture
		}
		invalid := []string{`null`, `{}`, `[]`, good + `{}`, strings.Replace(good, `"name":`, `"Name":`, 1), strings.Replace(good, `"name":`, `"name":"duplicate","name":`, 1), strings.Replace(good, `"etag":"fictional-etag"`, `"etag":null`, 1), strings.Replace(good, `"etag":"fictional-etag"`, `"etag":1`, 1), strings.Replace(good, `"name":"`+tagMetadataTarget(kind).Name+`"`, `"name":"tagKeys/999"`, 1), strings.TrimSuffix(good, "}") + `,"purposeData":{}}`, strings.Repeat(" ", (64<<10)+1)}
		for _, raw := range invalid {
			r, calls := tagMetadataFixture(t, kind, raw, 200)
			got, e := r.tagMetadata(context.Background(), tagMetadataTarget(kind))
			if e == nil || len(got) != 0 || *calls != 1 {
				t.Fatal("invalid metadata accepted")
			}
		}
		for _, code := range []int{302, 401, 403, 404, 429, 503} {
			r, calls := tagMetadataFixture(t, kind, `{"error":{"message":"sensitive text"}}`, code)
			got, e := r.tagMetadata(context.Background(), tagMetadataTarget(kind))
			if e == nil || len(got) != 0 || *calls != 1 || strings.Contains(e.Error(), "sensitive") {
				t.Fatal("tag error hidden/retried/leaked")
			}
		}
	}
}
func TestGoogleTagMetadataRejectsIdentityBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"account", "number", "kind", "name", "zero", "canceled"} {
		r, calls := tagMetadataFixture(t, googleTagKey, googleTagKeyFixture, 200)
		target := tagMetadataTarget(googleTagKey)
		ctx, cancel := context.WithCancel(context.Background())
		switch fault {
		case "account":
			target.Identity.Account = "other@example.com"
		case "number":
			target.Identity.ProjectNumber = "987654321"
		case "kind":
			target.Kind = "other"
		case "name":
			target.Name = "tagValues/123"
		case "zero":
			target.Name = "tagKeys/0"
		case "canceled":
			cancel()
		}
		got, e := r.tagMetadata(ctx, target)
		cancel()
		if e == nil || len(got) != 0 || *calls != 0 {
			t.Fatal("invalid target dispatched")
		}
	}
}
func TestGoogleTagMetadataCacheIdentityFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v3/tag") {
			return base.RoundTrip(req)
		}
		calls++
		raw := googleTagKeyFixture
		if strings.HasPrefix(req.URL.Path, "/v3/tagValues/") {
			raw = googleTagValueFixture
		} else {
			raw = strings.Replace(raw, "tagKeys/123", strings.TrimPrefix(req.URL.Path, "/v3/"), 1)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	now := runTestClock()
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, kind googleTagMetadataKind, name string, n int) {
		t.Helper()
		fields, e := c.readTagMetadata(ctx, common, kind, name)
		if e != nil || fields["name"] != name || calls != n {
			t.Fatal("metadata reuse changed", e, calls, n)
		}
		fields["name"] = "tampered"
	}
	check(context.Background(), googleTagKey, "tagKeys/123", 1)
	check(context.Background(), googleTagKey, "tagKeys/123", 1)
	check(context.Background(), googleTagKey, "tagKeys/789", 2)
	check(context.Background(), googleTagValue, "tagValues/456", 3)
	check(withFreshReads(context.Background()), googleTagKey, "tagKeys/123", 4)
	noteProviderMutation("network")
	check(context.Background(), googleTagKey, "tagKeys/123", 5)
	noteProviderMutation("lock")
	check(context.Background(), googleTagKey, "tagKeys/123", 5)
	now = now.Add(readDedupWindow)
	check(context.Background(), googleTagKey, "tagKeys/123", 6)
}
func TestGoogleTagMetadataHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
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
				_, _ = io.WriteString(w, googleTagKeyFixture)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasPrefix(req.URL.Path, "/v3/tag") {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, e := r.tagMetadata(ctx, tagMetadataTarget(googleTagKey))
			if (mode == "success" && (e != nil || len(raw) == 0)) || (mode != "success" && (e == nil || len(raw) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", e)
			}
		})
	}
}
func TestGoogleTagMetadataCapabilityRejectsMutationsAndScope(t *testing.T) {
	for _, fault := range []string{"method", "host", "name", "kind", "projection", "query", "body", "http", "fragment"} {
		endpoint := "https://cloudresourcemanager.googleapis.com/v3/tagKeys/123?alt=json&prettyPrint=false&fields=" + url.QueryEscape(googleTagKey.fields())
		method := "GET"
		var body io.Reader
		switch fault {
		case "method":
			method = "DELETE"
		case "host":
			endpoint = strings.Replace(endpoint, "cloudresourcemanager.googleapis.com", "foreign.invalid", 1)
		case "name":
			endpoint = strings.Replace(endpoint, "tagKeys/123", "tagKeys/789", 1)
		case "kind":
			endpoint = strings.Replace(endpoint, "tagKeys/123", "tagValues/123", 1)
		case "projection":
			endpoint = strings.Replace(endpoint, url.QueryEscape(googleTagKey.fields()), "name", 1)
		case "query":
			endpoint += "&fields=name"
		case "body":
			body = strings.NewReader(`{}`)
		case "http":
			endpoint = strings.Replace(endpoint, "https:", "http:", 1)
		case "fragment":
			endpoint += "#fragment"
		}
		guard := &googleTagMetadataHTTP{kind: googleTagKey, name: "tagKeys/123", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
		req, _ := http.NewRequest(method, endpoint, body)
		if _, e := guard.RoundTrip(req); e == nil {
			t.Fatal("unsafe request accepted")
		}
	}
}
func TestGoogleTagMetadataConnectedCanonicalHomeAndDR(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		t.Run(class, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			c.clock = func() time.Time { return time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC) }
			request := backupDenyFixture(t, class)
			request.ProjectNumber = "123456789"
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: request.ProjectNumber}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			bindingStatus := http.StatusOK
			target, _ := backupTarget(request)
			key := map[string]string{"name": request.TagKeyID, "parent": "projects/" + request.ProjectNumber, "shortName": target.key, "namespacedName": "example-project/" + target.key, "etag": "fictional-etag", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
			value := map[string]string{"name": request.TagValueID, "parent": request.TagKeyID, "shortName": class, "namespacedName": "example-project/" + target.key + "/" + class, "etag": "fictional-etag", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasPrefix(req.URL.Path, "/v3/tag") {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Path == "/v3/tagBindings" {
					parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
					raw, _ := json.Marshal(map[string]any{"tagBindings": []any{map[string]string{"name": "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, "parent": parent, "tagValue": request.TagValueID}}})
					return &http.Response{StatusCode: bindingStatus, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
				}
				fields := key
				if strings.HasPrefix(req.URL.Path, "/v3/tagValues/") {
					fields = value
				}
				raw, _ := json.Marshal(fields)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
			})
			c.googleIdentity = r
			// The canonical observation names the direct binding and hashes the
			// complete key and value metadata with it.
			parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
			original := BackupTagObservation{KeyID: request.TagKeyID, ValueID: request.TagValueID, KeyEtag: "fictional-etag", ValueEtag: "fictional-etag", BindingName: "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, Parent: parent, Location: target.location}
			hashed, _ := json.Marshal(struct {
				Key, Value map[string]string
				Binding    BackupTagObservation
			}{key, value, original})
			original.SHA256 = backupHash(hashed)
			migrated, e := c.observeBackupTags(context.Background(), common, request)
			if e != nil || migrated != original || calls != 3 {
				t.Fatal("canonical backup observation changed", e, migrated)
			}
			legacyCommands := func() string {
				return strings.Join(providerCommandLog(t, sdk), "\n")
			}
			if strings.Contains(legacyCommands(), "tags ") {
				t.Fatal("migrated metadata used legacy fallback")
			}
			key["parent"] = "projects/foreign-project"
			if failed, e := c.observeBackupTags(context.Background(), common, request); e == nil || failed != (BackupTagObservation{}) {
				t.Fatal("foreign tag accepted")
			}
			key["parent"] = "projects/" + request.ProjectNumber
			key["purpose"] = "GCE_FIREWALL"
			if failed, e := c.observeBackupTags(context.Background(), common, request); e == nil || failed != (BackupTagObservation{}) {
				t.Fatal("specialized tag accepted")
			}
			delete(key, "purpose")
			bindingStatus = http.StatusServiceUnavailable
			if failed, e := c.observeBackupTags(context.Background(), common, request); e == nil || failed != (BackupTagObservation{}) {
				t.Fatal("failed binding read accepted")
			}
			if strings.Contains(legacyCommands(), "tags ") {
				t.Fatal("binding failure used legacy fallback")
			}
		})
	}
}
func TestGoogleTagMetadataInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	key := os.Getenv("CTRLDB_TEST_GOOGLE_TAG_KEY")
	value := os.Getenv("CTRLDB_TEST_GOOGLE_TAG_VALUE")
	if filename == "" || key == "" || value == "" {
		t.Skip("explicit live metadata pair not configured")
	}
	identity := googleIdentityTarget{os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if identity.ProjectNumber == "" {
		t.Fatal("numeric identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	for _, target := range []googleTagMetadataTarget{{identity, googleTagKey, key}, {identity, googleTagValue, value}} {
		raw, e := r.tagMetadata(ctx, target)
		if e != nil {
			t.Fatal("live tag metadata failed")
		}
		fields, e := backupTagFields(raw, strings.ReplaceAll(target.Kind.fields(), ",", " "))
		if e != nil || fields["name"] != target.Name {
			t.Fatal("live tag identity invalid")
		}
	}
}
