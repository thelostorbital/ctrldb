// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type escrowTransport func(*http.Request) (*http.Response, error)

func (f escrowTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func escrowResponse(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"name":       "projects/123456789/secrets/ctrldb-staging-escrow-root/versions/1",
		"createTime": time.Now().UTC().Format(time.RFC3339Nano), "state": "ENABLED", "etag": `"synthetic"`,
		"clientSpecifiedPayloadChecksum": true,
		"replicationStatus":              map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestEscrowPOSTPreservesAcknowledgementAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	value := []byte("synthetic-host-secret")
	client := escrowAPIClient()
	client.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/ctrldb-staging-escrow-root:addVersion" || r.GetBody != nil || r.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Fatal("unexpected dispatch")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(raw)) != r.ContentLength {
			t.Fatal("wrong length")
		}
		var payload struct {
			Payload struct {
				Data []byte `json:"data"`
				CRC  string `json:"dataCrc32c"`
			} `json:"payload"`
		}
		if json.Unmarshal(raw, &payload) != nil || string(payload.Payload.Data) != string(value) || payload.Payload.CRC != strconv.FormatUint(uint64(crc32.Checksum(value, crc32.MakeTable(crc32.Castagnoli))), 10) {
			t.Fatal("wrong payload or checksum")
		}
		response := escrowResponse(t)
		cancel()
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	got, err := addEscrowVersion(ctx, client, "projects/example-project/secrets/ctrldb-staging-escrow-root", "123456789", []string{"us-central1"}, escrowToken{"synthetic-token", time.Now().Add(time.Hour)}, value, time.Now().UTC().Add(-time.Second))
	if err != nil || got.Version == "" || calls != 1 {
		t.Fatal("acknowledgement lost", err, calls)
	}
}

func TestEscrowPOSTNeverRetriesAmbiguousOrRejectedWrites(t *testing.T) {
	for _, fault := range []string{"lost-response", "forbidden", "redirect", "oversize", "malformed", "wrong-parent", "automatic", "checksum", "duplicate", "case", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			client := escrowAPIClient()
			client.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				if fault == "lost-response" {
					return nil, errors.New("synthetic transport failure")
				}
				body := escrowResponse(t)
				status := 200
				header := http.Header{}
				switch fault {
				case "forbidden":
					status = 403
				case "redirect":
					status = 307
					header.Set("Location", "https://example.invalid/secret")
				case "oversize":
					body = strings.Repeat("x", (32<<10)+1)
				case "malformed":
					body = "{"
				case "wrong-parent":
					body = strings.ReplaceAll(body, "123456789", "987654321")
				case "automatic":
					body = strings.ReplaceAll(body, "userManaged", "automatic")
				case "checksum":
					body = strings.ReplaceAll(body, `"clientSpecifiedPayloadChecksum":true`, `"clientSpecifiedPayloadChecksum":false`)
				case "duplicate":
					body = `{"state":"ENABLED",` + body[1:]
				case "case":
					body = strings.ReplaceAll(body, `"state"`, `"State"`)
				case "null":
					body = strings.ReplaceAll(body, `"state":"ENABLED"`, `"state":null`)
				case "trailing":
					body += "{}"
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			got, err := addEscrowVersion(context.Background(), client, "projects/example-project/secrets/ctrldb-staging-escrow-root", "123456789", []string{"us-central1"}, escrowToken{"synthetic-token", time.Now().Add(time.Hour)}, []byte("synthetic"), time.Now().UTC().Add(-time.Second))
			if err != errEscrow || got.Version != "" || calls != 1 {
				t.Fatal("failed write retried or accepted", err, calls)
			}
		})
	}
}

func TestEscrowBodyCloseErasesDataDuringConcurrentReads(t *testing.T) {
	data := []byte(strings.Repeat("synthetic", 1000))
	body := newEscrowBody(data)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(io.Discard, body) }()
	go func() { defer wg.Done(); _ = body.Close() }()
	wg.Wait()
	_ = body.Close()
	for _, b := range data {
		if b != 0 {
			t.Fatal("payload not erased")
		}
	}
	if n, err := body.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("closed body readable")
	}
}

func TestEscrowTokenRequiresExactMetadataIdentityAndScope(t *testing.T) {
	for _, fault := range []string{"valid", "project", "writer", "scopes", "type", "expiry", "duplicate", "control", "flavor"} {
		t.Run(fault, func(t *testing.T) {
			writer := "host@example-project.iam.gserviceaccount.com"
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host != "169.254.169.254" || r.Method != "GET" || r.Header.Get("Metadata-Flavor") != "Google" || r.Header.Get("Authorization") != "" {
					t.Fatal("unsafe metadata request")
				}
				value := ""
				switch r.URL.Path {
				case "/computeMetadata/v1/project/numeric-project-id":
					value = "123456789"
					if fault == "project" {
						value = "987654321"
					}
				case "/computeMetadata/v1/instance/service-accounts/" + writer + "/email":
					value = writer
					if fault == "writer" {
						value = "foreign@example-project.iam.gserviceaccount.com"
					}
				case "/computeMetadata/v1/instance/service-accounts/" + writer + "/scopes":
					value = "https://www.googleapis.com/auth/cloud-platform\n"
					if fault == "scopes" {
						value += "unexpected"
					}
				case "/computeMetadata/v1/instance/service-accounts/" + writer + "/token":
					value = `{"access_token":"synthetic-token-only-for-tests","expires_in":3600,"token_type":"Bearer"}`
					switch fault {
					case "type":
						value = strings.ReplaceAll(value, "Bearer", "Basic")
					case "expiry":
						value = strings.ReplaceAll(value, "3600", "59")
					case "duplicate":
						value = `{"expires_in":3600,` + value[1:]
					case "control":
						value = strings.ReplaceAll(value, "synthetic-token-only-for-tests", `synthetic-token-only-for-tests\n`)
					}
				default:
					t.Fatal("unexpected metadata path")
				}
				header := http.Header{"Metadata-Flavor": []string{"Google"}}
				if fault == "flavor" {
					header = http.Header{}
				}
				return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(value))}, nil
			})}
			token, err := readEscrowToken(context.Background(), client, writer, "123456789")
			if fault == "valid" {
				if err != nil || token.value == "" || calls != 4 {
					t.Fatal("valid metadata refused", err, calls)
				}
				return
			}
			if err != errEscrow || token.value != "" {
				t.Fatal("invalid metadata accepted")
			}
			expected := 4
			switch fault {
			case "project", "flavor":
				expected = 1
			case "writer":
				expected = 2
			case "scopes":
				expected = 3
			}
			if calls != expected {
				t.Fatal("continued after invalid metadata", calls)
			}
		})
	}
}
