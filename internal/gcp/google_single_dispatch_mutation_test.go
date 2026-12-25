// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type staticRoundTripper struct{}

func (staticRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{}`)), Header: http.Header{}}, nil
}

// A Go-client write must invalidate the dependency checks that read its kind,
// exactly as the legacy process transport did; a rejected request must not.
func TestSingleDispatchWriteNotesItsMutationKind(t *testing.T) {
	kind := "single-dispatch-test-kind"
	before := mutationVersion([]string{kind})
	transport := &googleSingleDispatchHTTP{base: staticRoundTripper{}, method: http.MethodPost, host: "compute.googleapis.com", path: "/compute/v1/x", mutation: kind}
	wrong, _ := http.NewRequest(http.MethodPost, "https://compute.googleapis.com/compute/v1/other", nil)
	if _, err := (&googleSingleDispatchHTTP{base: staticRoundTripper{}, method: http.MethodPost, host: "compute.googleapis.com", path: "/compute/v1/x", mutation: kind}).RoundTrip(wrong); err == nil || mutationVersion([]string{kind}) != before {
		t.Fatal("rejected request admitted or noted as a mutation")
	}
	request, _ := http.NewRequest(http.MethodPost, "https://compute.googleapis.com/compute/v1/x", nil)
	if _, err := transport.RoundTrip(request); err != nil || mutationVersion([]string{kind}) != before+1 {
		t.Fatal("dispatched write did not invalidate its dependency checks")
	}
	read := &googleSingleDispatchHTTP{base: staticRoundTripper{}, method: http.MethodGet, host: "compute.googleapis.com", path: "/compute/v1/x"}
	request, _ = http.NewRequest(http.MethodGet, "https://compute.googleapis.com/compute/v1/x", nil)
	if _, err := read.RoundTrip(request); err != nil || mutationVersion([]string{kind}) != before+1 {
		t.Fatal("read counted as a mutation")
	}
}
