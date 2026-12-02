// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func applicationDisableTargetFixture() sdkApplicationSecretDisableTarget {
	return sdkApplicationSecretDisableTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Environment: "example", Profile: "api", Version: "projects/123456789/secrets/ctrldb-example-app-api/versions/1", Etag: `"old-etag"`, CreatedAt: fixedClock().Add(-time.Minute)}
}

func TestApplicationSecretDisableTargetRequiresExactVersionAndEtag(t *testing.T) {
	good := applicationDisableTargetFixture()
	if !good.valid() {
		t.Fatal("valid target refused")
	}
	for _, fault := range []string{"account", "project", "number", "environment", "profile", "foreign", "alias", "zero", "leading-zero", "overflow", "escrow", "id-alias", "etag-empty", "etag-bare", "etag-control", "etag-quote", "etag-backslash", "etag-large", "time", "zone"} {
		t.Run(fault, func(t *testing.T) {
			bad := good
			switch fault {
			case "account":
				bad.Account = ""
			case "project":
				bad.Project = "../other"
			case "number":
				bad.ProjectNumber = "987654321"
			case "environment":
				bad.Environment = "foreign"
			case "profile":
				bad.Profile = "foreign"
			case "foreign":
				bad.Version = strings.Replace(bad.Version, "123456789", "987654321", 1)
			case "alias":
				bad.Version = strings.TrimSuffix(bad.Version, "1") + "latest"
			case "zero":
				bad.Version = strings.TrimSuffix(bad.Version, "1") + "0"
			case "leading-zero":
				bad.Version = strings.TrimSuffix(bad.Version, "1") + "01"
			case "overflow":
				bad.Version = strings.TrimSuffix(bad.Version, "1") + "18446744073709551616"
			case "escrow":
				bad.Version = strings.Replace(bad.Version, "app-api", "escrow-root", 1)
			case "id-alias":
				bad.Version = strings.Replace(bad.Version, "123456789", "example-project", 1)
			case "etag-empty":
				bad.Etag = ""
			case "etag-bare":
				bad.Etag = "old-etag"
			case "etag-control":
				bad.Etag = "\"old\netag\""
			case "etag-quote":
				bad.Etag = `"old"etag"`
			case "etag-backslash":
				bad.Etag = `"old\etag"`
			case "etag-large":
				bad.Etag = `"` + strings.Repeat("a", 255) + `"`
			case "time":
				bad.CreatedAt = time.Time{}
			case "zone":
				bad.CreatedAt = bad.CreatedAt.In(time.FixedZone("offset", 3600))
			}
			if bad.valid() {
				t.Fatal("unsafe target accepted", fault)
			}
		})
	}
}

// applicationDisableFake answers Secret Manager versions.disable requests and
// passes every other official-client request (identity reads) through.
type applicationDisableFake struct {
	next   http.RoundTripper
	status int
	reply  string
	mu     sync.Mutex
	paths  []string
	bodies []string
}

func (f *applicationDisableFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "secretmanager.googleapis.com" || !strings.HasSuffix(r.URL.Path, ":disable") {
		return f.next.RoundTrip(r)
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.paths = append(f.paths, r.Method+" "+r.URL.EscapedPath())
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
	return &http.Response{StatusCode: f.status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(f.reply)), Request: r}, nil
}

func TestApplicationSecretDisableTransportIsSingleDispatch(t *testing.T) {
	c, _ := testReadClient(t, "valid", 5*time.Second)
	target := applicationDisableTargetFixture()
	reply := `{"name":"projects/123456789/secrets/ctrldb-example-app-api/versions/1","state":"DISABLED","etag":"\"new-etag\""}`
	fake := &applicationDisableFake{next: c.googleIdentity.base, status: http.StatusOK, reply: reply}
	c.googleIdentity.base = fake
	raw, err := c.disableApplicationSecretVersion(context.Background(), target)
	if err != nil || string(raw) != reply {
		t.Fatal("original operation lost", err, string(raw))
	}
	if len(fake.paths) != 1 || fake.paths[0] != "POST /v1/"+target.Version+":disable" {
		t.Fatal("secret disable path changed", fake.paths)
	}
	var body map[string]any
	if json.Unmarshal([]byte(fake.bodies[0]), &body) != nil || len(body) != 1 || body["etag"] != target.Etag {
		t.Fatal("secret disable was not conditioned on the exact etag", fake.bodies[0])
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.disableApplicationSecretVersion(ctx, target); err == nil {
		t.Fatal("canceled secret disable dispatched")
	}
	bad := target
	bad.Version = strings.TrimSuffix(target.Version, "1") + "latest"
	if _, err := c.disableApplicationSecretVersion(context.Background(), bad); err == nil {
		t.Fatal("alias-based secret disable dispatched")
	}
	if len(fake.paths) != 1 {
		t.Fatal("rejected secret disable reached the provider")
	}
	// A provider failure is an unknown outcome: one dispatch, no retry, and a
	// redacted failure record for the journal.
	fake.status, fake.reply = http.StatusInternalServerError, `{"error":{"code":500,"message":"SYNTHETIC_SECRET"}}`
	partial, err := c.disableApplicationSecretVersion(context.Background(), target)
	if err != errApplicationSecretDisable || len(partial) == 0 || strings.Contains(string(partial), "SYNTHETIC_SECRET") {
		t.Fatal("ambiguous original operation lost or leaked", err, string(partial))
	}
	if len(fake.paths) != 2 {
		t.Fatal("ambiguous secret disable silently retried", fake.paths)
	}
}
