// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOSLoginProfileRequiresUnambiguousLinuxIdentity(t *testing.T) {
	raw := helperOutput("compute os-login describe-profile")
	if _, _, err := parseOSLoginProfile([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{
		strings.Replace(raw, `"primary":true`, `"primary":false`, 1),
		strings.Replace(raw, `"LINUX"`, `"WINDOWS"`, 1),
		strings.Replace(raw, `"username":`, `"Username":`, 1),
		strings.Replace(raw, `"username":`, `"systemId":"foreign","username":`, 1),
		strings.Replace(raw, `"username":`, `"systemId":null,"username":`, 1),
		strings.Replace(raw, `"username":`, `"unknown":true,"username":`, 1),
		strings.Replace(raw, `"username":`, `"username":"other","username":`, 1),
		strings.Replace(raw, `"1001234567"`, `"0"`, 1),
		strings.Replace(raw, `"1001234567"`, `"4294967295"`, 1),
		strings.Replace(raw, `"1001234567"`, `"4294967296"`, 1),
		strings.Replace(raw, `"1001234567"`, `"01"`, 1),
		strings.Replace(raw, `"1001234567"`, `1001234567`, 1),
		strings.Replace(raw, `"1001234567"`, `null`, 1),
		strings.Replace(raw, `operator_example_invalid`, `user;command`, 1),
		strings.Replace(raw, `[{`, `[{},{`, 1),
		strings.Replace(raw, `"123456789012345678901"`, `"operator@example.invalid"`, 1),
		raw + `{}`, `null`, `{}`, strings.Repeat(" ", 65537),
	} {
		if _, _, err := parseOSLoginProfile([]byte(fault)); err == nil {
			t.Fatal("ambiguous OS Login profile accepted")
		}
	}
}
func TestObserveOSLoginProfileUsesReadOnlyProjection(t *testing.T) {
	client, sdk := testReadClient(t, "valid", 5*time.Second)
	v, err := client.ObserveOSLoginProfile(context.Background(), "operator@example.invalid", "example-project")
	if err != nil {
		t.Fatal(err)
	}
	if v.Username() != "operator_example_invalid" || v.UID() != 1001234567 || v.GID() != 1001234567 || !v.FreshFor("operator@example.invalid", "example-project", fixedClock()) || v.FreshFor("other@example.invalid", "example-project", fixedClock()) || v.FreshFor("operator@example.invalid", "other-project", fixedClock()) || v.FreshFor("operator@example.invalid", "example-project", fixedClock().Add(time.Minute)) {
		t.Fatal("identity binding")
	}
	raw, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Count(text, "compute os-login describe-profile") != 2 {
		t.Fatal("profile not repeated or wrong projection")
	}
	// Both profile reads are the read-only login profile with the name and
	// POSIX account projection; every request is a read.
	profiles := 0
	for _, sent := range client.googleIdentity.base.(*gcloudEmulation).sent() {
		if sent.Method != http.MethodGet {
			t.Fatal("profile reader invoked mutation", sent.Method, sent.URL.Path)
		}
		if sent.URL.Host == "oslogin.googleapis.com" {
			if sent.URL.Path != "/v1/users/operator@example.invalid/loginProfile" || sent.URL.Query().Get("fields") != "name,posixAccounts" {
				t.Fatal("profile not repeated or wrong projection", sent.URL)
			}
			profiles++
		}
	}
	if profiles != 2 {
		t.Fatal("profile not repeated or wrong projection", profiles)
	}
	for _, verb := range []string{"ssh-keys", "import", "provision-posix", "sign-ssh", " create ", " delete ", " update "} {
		if strings.Contains(text, verb) {
			t.Fatal("profile reader invoked mutation", verb)
		}
	}
}
func TestObserveOSLoginProfileRejectsStaleOrCanceled(t *testing.T) {
	for _, fault := range []string{"expired", "canceled", "cross-account", "oslogin-profile-drift"} {
		t.Run(fault, func(t *testing.T) {
			scenario := "valid"
			if fault == "cross-account" || fault == "oslogin-profile-drift" {
				scenario = fault
			}
			client, sdk := testReadClient(t, scenario, 5*time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(time.Minute)
				}
			}
			if fault == "canceled" {
				cancel()
			}
			v, err := client.ObserveOSLoginProfile(ctx, "operator@example.invalid", "example-project")
			if err == nil || v.SHA256() != "" {
				t.Fatal("invalid profile evidence admitted")
			}
			if fault == "canceled" {
				if _, err = os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(err) {
					t.Fatal("canceled request dispatched")
				}
			}
		})
	}
}
