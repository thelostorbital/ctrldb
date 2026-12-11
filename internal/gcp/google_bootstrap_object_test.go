// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// bootstrapUploadFixture answers each upload with the next scripted outcome:
// "stall" blocks until the attempt's context ends, "ok" stores the object,
// "exists" answers 412, and "fail" answers 403. A stall may still store the
// object, as Google can complete an upload whose response never arrives.
func bootstrapUploadFixture(t *testing.T, outcomes []string, stallStores bool) (*googleIdentityReader, bootstrapObjectTarget, []byte, *[]string) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	executable := []byte("reviewed ctrldb-bootstrap executable")
	sum := sha256.Sum256(executable)
	digest := hex.EncodeToString(sum[:])
	target, err := newBootstrapObjectTarget("operator@example.com", "example-project", "123456789", "request-1",
		provision.BootstrapObjectBody{Bucket: "example-control", Object: provision.BootstrapObjectName(digest), SHA256: digest, ContentType: "application/octet-stream"}, executable)
	if err != nil {
		t.Fatal(err)
	}
	stored := bootstrapObjectObservation{Bucket: target.Bucket, Name: target.Object, Generation: "1700000000000001", Size: strconv.FormatInt(target.Size, 10),
		CRC32C: target.CRC32C, MD5Hash: target.MD5, ContentType: "application/octet-stream"}
	object, _ := json.Marshal(stored)
	var mu sync.Mutex
	exists := false
	seen := &[]string{}
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		respond := func(code int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		}
		mu.Lock()
		if req.Method == http.MethodGet {
			*seen = append(*seen, "read")
			present := exists
			mu.Unlock()
			if !present {
				return respond(404, `{"error":{"code":404}}`)
			}
			return respond(200, string(object))
		}
		uploads := 0
		for _, s := range *seen {
			if s != "read" {
				uploads++
			}
		}
		if uploads >= len(outcomes) {
			mu.Unlock()
			t.Fatal("unexpected upload")
		}
		outcome := outcomes[uploads]
		*seen = append(*seen, outcome)
		if req.URL.Query().Get("ifGenerationMatch") != "0" {
			mu.Unlock()
			t.Fatal("upload not create-only")
		}
		_, _ = io.Copy(io.Discard, req.Body)
		switch {
		case outcome == "stall":
			if stallStores {
				exists = true
			}
			mu.Unlock()
			<-req.Context().Done()
			return nil, req.Context().Err()
		case outcome == "ok" && !exists:
			exists = true
			mu.Unlock()
			return respond(200, string(object))
		case outcome == "ok" || outcome == "exists":
			mu.Unlock()
			return respond(412, `{"error":{"code":412}}`)
		}
		mu.Unlock()
		return respond(403, `{"error":{"code":403}}`)
	})
	return r, target, executable, seen
}

// Live attempt 127: one upload of the executable stalled for 271 s. An attempt
// ended by its own limit is sent again; a stalled upload that Google stored
// is adopted through the create-only refusal; other failures stop at once.
func TestInsertBootstrapObjectResendsStalledUpload(t *testing.T) {
	saved := bootstrapObjectAttemptTimeout
	bootstrapObjectAttemptTimeout = 200 * time.Millisecond
	t.Cleanup(func() { bootstrapObjectAttemptTimeout = saved })
	cases := []struct {
		name        string
		outcomes    []string
		stallStores bool
		ok          bool
		seen        string
	}{
		{"stall then upload", []string{"stall", "ok"}, false, true, "stall ok"},
		{"stalled upload stored then adopted", []string{"stall", "ok"}, true, true, "stall ok read"},
		{"stall twice then upload", []string{"stall", "stall", "ok"}, false, true, "stall stall ok"},
		{"stalls every time", []string{"stall", "stall", "stall"}, false, false, "stall stall stall"},
		{"refusal not resent", []string{"fail"}, false, false, "fail"},
		{"stall then refusal stops", []string{"stall", "fail"}, false, false, "stall fail"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, target, executable, seen := bootstrapUploadFixture(t, c.outcomes, c.stallStores)
			raw, err := r.insertBootstrapObject(context.Background(), target, executable)
			if got := strings.Join(*seen, " "); got != c.seen {
				t.Fatal("dispatches", got)
			}
			if !c.ok {
				if err == nil || len(raw) != 0 {
					t.Fatal("failed upload returned evidence")
				}
				return
			}
			observed, parseErr := parseBootstrapObjectObservation(raw)
			if err != nil || parseErr != nil || !observed.matches(target) {
				t.Fatal("upload not verified", err, parseErr)
			}
		})
	}
}

func TestInsertBootstrapObjectStopsWhenCallerContextEnds(t *testing.T) {
	saved := bootstrapObjectAttemptTimeout
	bootstrapObjectAttemptTimeout = time.Minute
	t.Cleanup(func() { bootstrapObjectAttemptTimeout = saved })
	r, target, executable, seen := bootstrapUploadFixture(t, []string{"stall", "ok"}, false)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if raw, err := r.insertBootstrapObject(ctx, target, executable); err == nil || len(raw) != 0 || strings.Join(*seen, " ") != "stall" {
		t.Fatal("resent after the caller's deadline", *seen)
	}
}
