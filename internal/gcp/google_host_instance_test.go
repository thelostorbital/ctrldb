// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleHostInstanceAttachment(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "name", "disk", "index", "unknown", "duplicate", "malformed", "denied", "absent", "cancel", "expiry", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target := hostDiskReadFixture(t)
			_, instance, boot, data := hostDiskFixture(t)
			legacyBinding, legacy, err := c.observeHostDisks(context.Background(), target, false)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			instances, disks := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.Contains(req.URL.Path, "/instances/") {
					instances++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || req.URL.Query().Get("fields") != googleInstanceHostAttachment.fields() || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != target.Project || disks != (instances-1)*2 {
						t.Fatal("instance request/order")
					}
					raw, status := instance, http.StatusOK
					if instances == 2 {
						switch fault {
						case "replacement":
							raw = strings.Replace(raw, `"id":"1001"`, `"id":"9999"`, 1)
						case "name":
							raw = strings.ReplaceAll(raw, "example-node", "foreign-node")
						case "disk":
							raw = strings.ReplaceAll(raw, "example-data", "foreign-data")
						case "index":
							raw = strings.Replace(raw, `"index":0,`, "", 1)
						case "unknown":
							raw = `{"extra":true,` + raw[1:]
						case "duplicate":
							raw = `{"id":"1001",` + raw[1:]
						case "malformed":
							raw = `{`
						case "denied":
							raw, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
						case "absent":
							raw, status = `{"error":{"message":"sensitive"}}`, http.StatusNotFound
						case "cancel":
							cancel()
						case "expiry":
							at = at.Add(time.Minute)
						}
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				disks++
				id, raw := target.Boot.ID, boot
				if disks%2 == 0 {
					id, raw = target.Data.ID, data
				}
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/"+id || instances != (disks-1)/2+1 {
					t.Fatal("disk request/order")
				}
				return inheritedRoleHTTPResponse(req, raw, http.StatusOK), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			before := len(commandLog(t, sdk))
			if fault == "invalid" {
				target.Instance.ID = "example-node"
			}
			got, snapshot, err := c.observeHostDisks(ctx, target, false)
			if fault == "none" {
				actual, _ := json.Marshal(snapshot)
				expected, _ := json.Marshal(legacy)
				if err != nil || got != legacyBinding || !bytes.Equal(actual, expected) || instances != 2 || disks != 4 {
					t.Fatal("canonical snapshot/binding changed", err)
				}
			} else if err == nil || !got.ObservedAt().IsZero() || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe evidence", err)
			}
			if fault == "denied" || fault == "absent" {
				var re *ReadError
				if !errors.As(err, &re) || re.kind != ReadFailureProcess || re.source != "host instance attachment" {
					t.Fatal("failure classification", err)
				}
			}
			if fault == "invalid" && (instances != 0 || disks != 0 || len(commandLog(t, sdk)) != before) {
				t.Fatal("invalid identity dispatched")
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if strings.Contains(log, "compute instances describe") || strings.Contains(log, "compute disks describe") {
				t.Fatal("legacy fallback")
			}
			if fault != "invalid" && (instances != 2 || disks < 2 || disks > 4) {
				t.Fatal("read count", instances, disks)
			}
		})
	}
}

func TestGoogleHostInstanceProjectionAdmission(t *testing.T) {
	target := googleOriginalInstanceTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1-a", "1001"}
	req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
	transport := &googleOriginalInstanceHTTP{target: target, kind: googleInstanceReadKind(255), base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unknown projection dispatched"); return nil, nil })}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("unknown projection accepted")
	}
	expected := strings.ReplaceAll(hostInstanceProjection, "[]", "")
	fields := googleInstanceHostAttachment.fields()
	prefix, children, ok := strings.Cut(fields, "disks(")
	if !ok {
		t.Fatal("missing disk projection")
	}
	selected := prefix + "disks." + strings.ReplaceAll(strings.TrimSuffix(children, ")"), ",", ",disks.")
	if selected != expected {
		t.Fatal("host projection differs from original")
	}
	if googleInstanceProvisioned.fields() != googleInstanceReadbackFields {
		t.Fatal("provisioned projection changed")
	}
}
