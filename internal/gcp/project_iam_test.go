// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func projectIAMFixture() ProjectIAMRequest {
	return ProjectIAMRequest{"operator@example.invalid", "example-project", "compute.networks.create"}
}
func projectIAMResult(overall, allow, deny, boundary string) string {
	return fmt.Sprintf(`{"accessTuple":{"principal":"operator@example.invalid","fullResourceName":"//cloudresourcemanager.googleapis.com/projects/example-project","permission":"compute.networks.create"},"overall":%q,"allow":%q,"deny":%q,"boundary":%q}`, overall, "ALLOW_ACCESS_STATE_"+allow, "DENY_ACCESS_STATE_"+deny, "PAB_ACCESS_STATE_"+boundary)
}
func TestProjectIAMRequiresPrincipalBoundary(t *testing.T) {
	for _, tc := range []struct {
		overall, allow, deny, boundary string
		valid, grant                   bool
	}{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED", true, true},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ENFORCED", true, true},
		{"UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO", true, false},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", true, false},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED", true, false},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", "ALLOWED", true, false},
		{"UNKNOWN_CONDITIONAL", "UNKNOWN_CONDITIONAL", "NOT_DENIED", "ALLOWED", true, false},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO", false, false},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", false, false},
		{"CAN_ACCESS", "GRANTED", "DENIED", "ALLOWED", false, false},
		{"CAN_ACCESS", "UNKNOWN_CONDITIONAL", "NOT_DENIED", "ALLOWED", false, false},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED", false, false},
		{"UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "ALLOWED", false, false},
		{"UNKNOWN_CONDITIONAL", "GRANTED", "NOT_DENIED", "ALLOWED", false, false},
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "FUTURE", false, false},
	} {
		t.Run(tc.overall+"/"+tc.allow+"/"+tc.deny+"/"+tc.boundary, func(t *testing.T) {
			got, err := parseProjectIAM([]byte(projectIAMResult(tc.overall, tc.allow, tc.deny, tc.boundary)), projectIAMFixture())
			if (err == nil) != tc.valid || got.granted() != tc.grant {
				t.Fatal(got, err)
			}
		})
	}
	raw := projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
	for _, bad := range []string{
		raw + `{}`, `null`, strings.Replace(raw, `"boundary":`, `"future":`, 1),
		strings.Replace(raw, `"overall":`, `"overall":"CAN_ACCESS","overall":`, 1),
		strings.Replace(raw, "example-project", "foreign-project", 1),
		strings.Replace(raw, "operator@example.invalid", "other@example.invalid", 1),
		strings.Replace(raw, "compute.networks.create", "compute.networks.delete", 1),
		strings.Replace(raw, `"boundary":`, `"Boundary":`, 1),
	} {
		if _, err := parseProjectIAM([]byte(bad), projectIAMFixture()); err == nil {
			t.Fatal("unbound/incomplete response admitted")
		}
	}
}
func TestProjectIAMBridgeScopeAndIdentity(t *testing.T) {
	c, runtime, request := pricingBridgeFixture(t, "printf '%s' '{}'\n")
	target := projectIAMFixture()
	if _, err := c.boundary.runSDKProjectIAM(context.Background(), request, runtime, target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ProjectIAMRequest){func(r *ProjectIAMRequest) { r.Account = "" }, func(r *ProjectIAMRequest) { r.Project = "../foreign" }, func(r *ProjectIAMRequest) { r.Permission = "compute.networks.create\n" }} {
		changed := target
		mutate(&changed)
		if _, err := c.boundary.runSDKProjectIAM(context.Background(), request, runtime, changed); err == nil {
			t.Fatal("invalid scope admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.boundary.runSDKProjectIAM(ctx, request, runtime, target); err == nil {
		t.Fatal("canceled evaluation admitted")
	}
	if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
		t.Fatal(err)
	}
	if _, err := c.boundary.runSDKProjectIAM(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replacement interpreter admitted")
	}
}
func TestProjectIAMObservation(t *testing.T) {
	for _, fault := range []string{"grant", "unknown boundary", "warning", "failed", "drift", "expires", "rollback", "canceled", "identity drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			raw := projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			if fault == "unknown boundary" {
				raw = projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO")
			}
			python := filepath.Join(t.TempDir(), "python")
			body := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\nprintf '%s' '" + raw + "'\n"
			switch fault {
			case "warning":
				body += "printf 'SYNTHETIC_SECRET' >&2\n"
			case "failed":
				body += "exit 1\n"
			case "drift":
				body = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/iam-read-once\" ]; then printf '%s' '" + projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO") + "'; else touch \"$CLOUDSDK_CONFIG/iam-read-once\"; printf '%s' '" + raw + "'; fi\n"
			case "identity drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789012","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"123456789013","lifecycleState":"ACTIVE"}`)
			}
			if err := os.WriteFile(python, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "expires" || fault == "rollback" {
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						if fault == "rollback" {
							return fixedClock().Add(-time.Second)
						}
						return fixedClock().Add(time.Minute)
					}
					return fixedClock()
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			o, err := c.ObserveProjectIAM(ctx, projectIAMFixture())
			if fault == "grant" || fault == "unknown boundary" {
				if err != nil || !o.FreshFor(projectIAMFixture(), fixedClock()) || o.GrantedFor(projectIAMFixture(), fixedClock()) != (fault == "grant") {
					t.Fatal(o, err)
				}
				if o.GrantedFor(projectIAMFixture(), fixedClock().Add(30*time.Second)) || o.FreshFor(projectIAMFixture(), fixedClock().Add(-time.Second)) || o.FreshFor(ProjectIAMRequest{}, fixedClock()) {
					t.Fatal("scope/expiry escaped")
				}
				b := o.JSON()
				b[0] = '!'
				if !json.Valid(o.JSON()) {
					t.Fatal("aliased document")
				}
			} else if err == nil || len(o.JSON()) != 0 {
				t.Fatal("unsafe observation admitted", err)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider stderr leaked")
			}
		})
	}
}
