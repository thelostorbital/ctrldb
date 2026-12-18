// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const projectBootFixture = `{"id":"987654321","name":"example-project","commonInstanceMetadata":{"fingerprint":"YWJjZA==","items":[{"key":"ssh-keys"}]}}`

func projectBootClient(t *testing.T) (*ReadClient, string) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
	return c, sdk
}
func TestProjectBootMetadataReadsKeysOnlyAndBindsDistinctComputeID(t *testing.T) {
	c, sdk := projectBootClient(t)
	p, err := c.ObserveProjectBootMetadata(context.Background(), "operator@example.invalid", "example-project")
	if err != nil {
		t.Fatal(err)
	}
	if !p.FreshFor("operator@example.invalid", "example-project", fixedClock()) || p.FreshFor("operator@example.invalid", "foreign-project", fixedClock()) || p.FreshFor("operator@example.invalid", "example-project", fixedClock().Add(bootMetadataEvidenceLifetime)) {
		t.Fatal("unbound metadata evidence")
	}
	calls := providerReads(t, sdk)
	if len(calls) != 2 {
		t.Fatal("missing repeated metadata reads", calls)
	}
	for _, line := range calls {
		if !strings.Contains(line, "--format=json("+googleProjectBootFields+")") || strings.Contains(line, "value") || !strings.Contains(line, "--project=example-project") || !strings.Contains(line, "--account=operator@example.invalid") {
			t.Fatal("unsafe metadata projection", line)
		}
	}
}
func TestProjectBootMetadataRejectsCodeUnknownKeysAndAmbiguity(t *testing.T) {
	for _, key := range []string{"startup-script", "startup-script-url", "shutdown-script", "shutdown-script-url", "user-data", "user-data-encoding", "enable-osconfig", "unknown-guest-setting", "SSH-KEYS"} {
		raw := strings.Replace(projectBootFixture, "ssh-keys", key, 1)
		if _, err := parseProjectBootMetadata([]byte(raw), "example-project"); err == nil {
			t.Fatal("inherited guest behavior admitted", key)
		}
	}
	for _, raw := range []string{
		strings.Replace(projectBootFixture, `"key":"ssh-keys"`, `"key":"ssh-keys","value":"SYNTHETIC_SECRET_VALUE"`, 1),
		strings.Replace(projectBootFixture, `"id":`, `"ID":`, 1),
		strings.Replace(projectBootFixture, `"key":`, `"Key":`, 1),
		strings.Replace(projectBootFixture, `"id":"987654321"`, `"id":"987654321","id":"987654321"`, 1),
		strings.Replace(projectBootFixture, `[{"key":"ssh-keys"}]`, `null`, 1),
		strings.Replace(projectBootFixture, `[{"key":"ssh-keys"}]`, `[{"key":"ssh-keys"},{"key":"ssh-keys"}]`, 1),
		strings.Replace(projectBootFixture, "example-project", "foreign-project", 1),
		projectBootFixture + "{}",
	} {
		if _, err := parseProjectBootMetadata([]byte(raw), "example-project"); err == nil {
			t.Fatal("ambiguous metadata admitted")
		}
	}
	empty := `{"id":"987654321","name":"example-project","commonInstanceMetadata":{"fingerprint":"YWJjZA=="}}`
	if _, err := parseProjectBootMetadata([]byte(empty), "example-project"); err != nil {
		t.Fatal("provider empty metadata shape refused", err)
	}
}
func TestProjectBootMetadataRefusesDriftFailureExpiryAndCancellation(t *testing.T) {
	for _, fault := range []string{"drift", "provider failure", "expired", "backward", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := projectBootClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "drift":
				scriptResponseSequence(t, sdk, "compute_project-info_describe", projectBootFixture, strings.Replace(projectBootFixture, "YWJjZA==", "YWJjZQ==", 1))
			case "provider failure":
				scriptResponse(t, sdk, "compute_project-info_describe", `{"error":"SYNTHETIC_SECRET_VALUE"}`, 1)
			case "canceled":
				cancel()
			case "expired", "backward":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			p, err := c.ObserveProjectBootMetadata(ctx, "operator@example.invalid", "example-project")
			if err == nil || p.SHA256() != "" {
				t.Fatal("failed metadata check yielded proof")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("raw metadata output leaked")
			}
			if fault == "canceled" && len(commandLog(t, sdk)) != 0 {
				t.Fatal("canceled request dispatched")
			}
		})
	}
}
