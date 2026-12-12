// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The official metadata client keeps the former identity-source guarantees:
// only the fixed link-local URL, only the flavor header, one request with no
// retry, and strict response flavor, encoding and size checks.
func TestHostMetadataReadsThroughOfficialClient(t *testing.T) {
	for _, mode := range []string{"ok", "override", "unavailable", "quota", "absent", "flavor", "duplicate flavor", "encoding", "empty", "oversize", "limit", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "override" {
				t.Setenv("GCE_METADATA_HOST", "127.0.0.1:9")
			}
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.String() != "http://169.254.169.254/computeMetadata/v1/instance/disks/?recursive=true" || len(r.Header) != 1 || r.Header.Get("Metadata-Flavor") != "Google" || r.Body != nil {
					t.Fatal("identity source or headers changed", r.URL.String(), r.Header)
				}
				status, body := http.StatusOK, "disk-fixture"
				header := http.Header{"Metadata-Flavor": {"Google"}}
				switch mode {
				case "unavailable":
					status = http.StatusServiceUnavailable
				case "quota":
					status = http.StatusTooManyRequests
				case "absent":
					status = http.StatusNotFound
				case "flavor":
					header = http.Header{}
				case "duplicate flavor":
					header["Metadata-Flavor"] = []string{"Google", "Google"}
				case "encoding":
					header.Set("Content-Encoding", "gzip")
				case "empty":
					body = ""
				case "oversize":
					body = strings.Repeat("x", 17)
				case "limit":
					body = strings.Repeat("x", 16)
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			value, err := metadataValueBounded(ctx, client, "instance/disks/?recursive=true", 16)
			switch mode {
			case "ok":
				if err != nil || value != "disk-fixture" || calls != 1 {
					t.Fatal("value changed", err, calls)
				}
			case "limit":
				if err != nil || value != strings.Repeat("x", 16) || calls != 1 {
					t.Fatal("bounded value refused", err, calls)
				}
			case "override", "canceled":
				if err != errHostIdentity || value != "" || calls != 0 {
					t.Fatal("redirected or canceled identity read dispatched", calls)
				}
			default:
				if err != errHostIdentity || value != "" || calls != 1 {
					t.Fatal("failure accepted or retried", err, calls)
				}
			}
		})
	}
}

func TestHostMetadataTransportAdmitsOneExactRequest(t *testing.T) {
	calls := 0
	tr := &hostMetadataHTTP{client: &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader("v"))}, nil
	})}, url: "http://169.254.169.254/computeMetadata/v1/instance/id", limit: 32}
	request := func(url, flavor string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if flavor != "" {
			r.Header.Set("Metadata-Flavor", flavor)
		}
		return r
	}
	for _, r := range []*http.Request{
		request("http://metadata.google.internal/computeMetadata/v1/instance/id", "Google"),
		request("http://169.254.169.254/computeMetadata/v1/instance/zone", "Google"),
		request("https://169.254.169.254/computeMetadata/v1/instance/id", "Google"),
		request("http://169.254.169.254/computeMetadata/v1/instance/id", ""),
	} {
		if res, err := tr.RoundTrip(r); err == nil || res != nil {
			t.Fatal("foreign request admitted", r.URL.String())
		}
	}
	if res, err := tr.RoundTrip(request("http://169.254.169.254/computeMetadata/v1/instance/id", "Google")); err != nil || res == nil {
		t.Fatal("exact request refused", err)
	}
	if res, err := tr.RoundTrip(request("http://169.254.169.254/computeMetadata/v1/instance/id", "Google")); err == nil || res != nil || calls != 1 {
		t.Fatal("second request admitted", calls)
	}
}
