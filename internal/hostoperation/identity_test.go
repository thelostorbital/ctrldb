// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type identityTransport func(*http.Request) (*http.Response, error)

func (f identityTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fixtureMetadataValues() map[string]string {
	return map[string]string{
		"/computeMetadata/v1/project/project-id":         "example-project",
		"/computeMetadata/v1/project/numeric-project-id": "123456789012",
		"/computeMetadata/v1/instance/zone":              "projects/123456789012/zones/us-central1-a",
		"/computeMetadata/v1/instance/id":                "1234567890123456789",
		"/computeMetadata/v1/instance/disks/":            `[{"deviceName":"example-boot","index":0,"interface":"SCSI","mode":"READ_WRITE","type":"PERSISTENT"},{"deviceName":"example-data","index":1,"interface":"SCSI","mode":"READ_WRITE","type":"PERSISTENT"}]`,
	}
}

// Existing filesystem/claim tests isolate the metadata dependency. The tests
// below exercise the same acquisition gate over actual HTTP wire responses.
func fixtureMetadataClient() *http.Client {
	return &http.Client{Transport: identityTransport(func(r *http.Request) (*http.Response, error) {
		value := fixtureMetadataValues()[r.URL.Path]
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader(value))}, nil
	})}
}
func wireMetadataClient(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := metadataClient()
	transport := client.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "169.254.169.254:80" {
			t.Errorf("unexpected metadata destination %q %q", network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}
func TestHostAcquisitionVerifiesMetadataBeforeWritingClaim(t *testing.T) {
	for _, fault := range []string{"none", "balanced disks", "project", "project number", "leading zero", "zone", "zone project", "instance", "newline", "oversize", "empty", "missing flavor", "duplicate flavor", "encoding", "status", "redirect", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			values := fixtureMetadataValues()
			switch fault {
			case "balanced disks":
				values["/computeMetadata/v1/instance/disks/"] = strings.ReplaceAll(values["/computeMetadata/v1/instance/disks/"], "PERSISTENT", "PERSISTENT-BALANCED")
			case "project":
				values["/computeMetadata/v1/project/project-id"] = "wrong-project"
			case "project number":
				values["/computeMetadata/v1/project/numeric-project-id"] = "18446744073709551616"
			case "leading zero":
				values["/computeMetadata/v1/project/numeric-project-id"] = "0123456789012"
			case "zone":
				values["/computeMetadata/v1/instance/zone"] = "projects/123456789012/zones/us-central1-b"
			case "zone project":
				values["/computeMetadata/v1/instance/zone"] = "projects/999999999999/zones/us-central1-a"
			case "instance":
				values["/computeMetadata/v1/instance/id"] = "1234567890123456790"
			case "newline":
				values["/computeMetadata/v1/instance/id"] += "\n"
			case "oversize":
				values["/computeMetadata/v1/instance/id"] = strings.Repeat("1", 257)
			case "empty":
				values["/computeMetadata/v1/instance/id"] = ""
			}
			var calls atomic.Int32
			client := wireMetadataClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.Host != "169.254.169.254" || r.Header.Get("Metadata-Flavor") != "Google" || r.Header.Get("Authorization") != "" || (r.URL.RawQuery != "" && (r.URL.Path != "/computeMetadata/v1/instance/disks/" || r.URL.RawQuery != "recursive=true")) {
					t.Error("unexpected metadata request")
				}
				value, ok := values[r.URL.Path]
				if !ok {
					t.Error("unexpected metadata path")
					w.WriteHeader(404)
					return
				}
				if fault == "deadline" {
					<-r.Context().Done()
					return
				}
				if fault != "missing flavor" {
					w.Header().Set("Metadata-Flavor", "Google")
				}
				switch fault {
				case "duplicate flavor":
					w.Header().Add("Metadata-Flavor", "Google")
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "status":
					w.WriteHeader(403)
					return
				case "redirect":
					w.Header().Set("Location", "http://169.254.169.254/forbidden")
					w.WriteHeader(302)
					return
				}
				if _, err := io.WriteString(w, value); err != nil {
					t.Error(err)
				}
			})
			claim, err := acquireOnHost(ctx, root, request, key, now, client)
			if fault == "none" || fault == "balanced disks" {
				if err != nil {
					t.Fatal(err)
				}
				if err := claim.Close(); err != nil {
					t.Fatal(err)
				}
				if calls.Load() != 10 {
					t.Fatal("incomplete identity observation")
				}
				return
			}
			if err == nil || claim != nil {
				t.Fatal("unverified host acquired claim")
			}
			if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
				t.Fatal("identity rejection wrote claim")
			}
			if fault == "redirect" && calls.Load() != 1 {
				t.Fatal("followed redirect or retried")
			}
			if fault == "canceled" && calls.Load() != 0 {
				t.Fatal("canceled acquisition queried provider")
			}
		})
	}
}
func TestProductionMetadataClientIgnoresAmbientProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example.invalid:8080")
	t.Setenv("GCE_METADATA_HOST", "attacker.example.invalid")
	c := metadataClient()
	defer c.CloseIdleConnections()
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableCompression || tr.DisableKeepAlives || tr.MaxIdleConns != 2 || tr.MaxIdleConnsPerHost != 2 || tr.IdleConnTimeout != 30*time.Second || tr.MaxResponseHeaderBytes != 8192 || c.Timeout != 3*time.Second || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("metadata transport permits ambient routing or unbounded responses")
	}
}

func TestMetadataConnectionReuseStillReadsFreshIdentityBeforeClaim(t *testing.T) {
	root, request, key, now := fixture(t)
	values := fixtureMetadataValues()
	var calls, dials atomic.Int32
	var changed atomic.Bool
	client := wireMetadataClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Metadata-Flavor", "Google")
		value := values[r.URL.Path]
		if changed.Load() && r.URL.Path == "/computeMetadata/v1/instance/id" {
			value = "1234567890123456790"
		}
		_, _ = io.WriteString(w, value)
	})
	transport := client.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, network, address)
	}
	for range 2 {
		if err := verifyHostIdentity(context.Background(), client, request); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 10 || dials.Load() != 1 {
		t.Fatalf("wanted ten fresh reads on one connection, got %d reads and %d connections", calls.Load(), dials.Load())
	}
	changed.Store(true)
	if claim, err := acquireOnHost(context.Background(), root, request, key, now, client); err == nil || claim != nil {
		t.Fatal("reused connection concealed changed identity")
	}
	if calls.Load() != 14 || dials.Load() != 1 {
		t.Fatal("drift was not checked over the original connection")
	}
	if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
		t.Fatal("changed identity created a claim")
	}
}
func TestHostAcquireRefusesUnsupportedRuntime(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported host runtime")
	}
	root, request, key, now := fixture(t)
	pub, signer, admission := admissionFixture(t, request, now)
	verified := signAdmission(t, pub, signer, admission, now)
	if _, err := AcquireAdmitted(context.Background(), root, verified, key, now); err == nil {
		t.Fatal("unsupported host admitted")
	}
	if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
		t.Fatal("unsupported host wrote claim")
	}
}
