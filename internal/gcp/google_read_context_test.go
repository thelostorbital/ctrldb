// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// contextBoundBody behaves like a network body still in flight: each read
// fails once the request context has ended.
type contextBoundBody struct {
	ctx    context.Context
	reader io.Reader
}

func (b contextBoundBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.reader.Read(p)
}
func (contextBoundBody) Close() error { return nil }

type contextBoundTransport struct {
	requests []*http.Request
	err      error
}

func (t *contextBoundTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.requests = append(t.requests, request)
	if t.err != nil {
		return nil, t.err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: contextBoundBody{request.Context(), strings.NewReader("lock record")}}, nil
}

func TestGoogleReadContextKeepsBodyReadableUntilClose(t *testing.T) {
	base := &contextBoundTransport{}
	wrapped := googleReadContextHTTP{ctx: context.Background(), base: base}
	request, err := http.NewRequest(http.MethodGet, "https://storage.googleapis.com/storage/v1/b/bucket/o/object", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := wrapped.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "lock record" {
		t.Fatalf("body read after RoundTrip returned: %q %v", body, err)
	}
	sent := base.requests[0].Context()
	if sent.Err() != nil {
		t.Fatal("request context released before the body closed")
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(sent.Err(), context.Canceled) {
		t.Fatal("closing the body did not release the request context")
	}
	_ = response.Body.Close()
}

func TestGoogleReadContextCancelsBodyWithOperation(t *testing.T) {
	operation, cancel := context.WithCancel(context.Background())
	base := &contextBoundTransport{}
	request, _ := http.NewRequest(http.MethodGet, "https://storage.googleapis.com/storage/v1/b/bucket/o/object", nil)
	response, err := googleReadContextHTTP{ctx: operation, base: base}.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	cancel()
	// context.AfterFunc propagates the cancellation from its own goroutine.
	select {
	case <-base.requests[0].Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("operation cancellation did not reach the request context")
	}
	if _, err := io.ReadAll(response.Body); !errors.Is(err, context.Canceled) {
		t.Fatal("operation cancellation did not stop the body read", err)
	}
	if _, err := (googleReadContextHTTP{ctx: operation, base: base}).RoundTrip(request); !errors.Is(err, context.Canceled) || len(base.requests) != 1 {
		t.Fatal("a cancelled operation dispatched a request")
	}
}

func TestGoogleReadContextReleasesOnTransportError(t *testing.T) {
	base := &contextBoundTransport{err: errors.New("unavailable")}
	request, _ := http.NewRequest(http.MethodGet, "https://storage.googleapis.com/storage/v1/b/bucket", nil)
	response, err := googleReadContextHTTP{ctx: context.Background(), base: base}.RoundTrip(request)
	if err == nil || response != nil {
		t.Fatal("transport error not returned")
	}
	if !errors.Is(base.requests[0].Context().Err(), context.Canceled) {
		t.Fatal("request context retained after a transport error")
	}
}
