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

const trustedImagesAllow = `{"constraint":"constraints/compute.trustedImageProjects","listPolicy":{"allValues":"ALLOW"}}`
const trustedImagesCommand = "resource-manager_org-policies_describe_compute.trustedImageProjects"

func TestTrustedImagePolicyRejectsUnknownAmbiguousAndDeniedRules(t *testing.T) {
	for _, list := range []string{
		`{"allValues":"ALLOW"}`, `{"allowedValues":["projects/example-images"]}`,
		`{"allowedValues":["is:projects/example-images"],"deniedValues":["projects/other-images"]}`,
		`{"deniedValues":["projects/other-images"]}`,
	} {
		raw := `{"constraint":"constraints/compute.trustedImageProjects","listPolicy":` + list + `}`
		if _, err := parseTrustedImagePolicy([]byte(raw), "example-images"); err != nil {
			t.Fatal("valid effective policy refused", err)
		}
	}
	for _, list := range []string{
		`{}`, `null`, `{"allValues":"DENY"}`, `{"allValues":"unknown"}`,
		`{"allValues":"ALLOW","allowedValues":[]}`, `{"allValues":"ALLOW","deniedValues":["projects/example-images"]}`,
		`{"allowedValues":["projects/other-images"]}`, `{"allowedValues":["projects/example-images"],"deniedValues":["projects/example-images"]}`,
		`{"allowedValues":["projects/example-images","is:projects/example-images"]}`,
		`{"deniedValues":["under:organizations/12345"]}`, `{"deniedValues":null}`,
		`{"allValues":"ALLOW","inheritFromParent":true}`, `{"allValues":"ALLOW","allValues":"DENY"}`,
		`{"AllValues":"ALLOW"}`, `{"allValues":"ALLOW","suggestedValue":"projects/example-images"}`,
	} {
		raw := `{"constraint":"constraints/compute.trustedImageProjects","listPolicy":` + list + `}`
		if _, err := parseTrustedImagePolicy([]byte(raw), "example-images"); err == nil {
			t.Fatal("unsafe policy accepted", list)
		}
	}
	for _, raw := range []string{
		trustedImagesAllow + `{}`, strings.Replace(trustedImagesAllow, `"constraint":`, `"Constraint":`, 1),
		strings.Replace(trustedImagesAllow, `"listPolicy":`, `"version":1,"listPolicy":`, 1),
		strings.Replace(trustedImagesAllow, `"listPolicy":`, `"version":null,"listPolicy":`, 1),
		strings.Replace(trustedImagesAllow, "trustedImageProjects", "foreignConstraint", 1),
		strings.Replace(trustedImagesAllow, `"listPolicy":`, `"restoreDefault":{},"listPolicy":`, 1),
	} {
		if _, err := parseTrustedImagePolicy([]byte(raw), "example-images"); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}

func trustedImagesClient(t *testing.T) (*ReadClient, string) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, trustedImagesCommand, trustedImagesAllow, 0)
	return c, sdk
}

func TestTrustedImagePolicyBindsScopeAndRereadsEffectivePolicy(t *testing.T) {
	c, sdk := trustedImagesClient(t)
	p, err := c.ObserveTrustedImagePolicy(context.Background(), "operator@example.invalid", "example-project", "example-images")
	if err != nil || !p.FreshFor("operator@example.invalid", "example-project", "example-images", fixedClock()) {
		t.Fatal("missing policy proof", err)
	}
	for _, scope := range [][3]string{{"other@example.invalid", "example-project", "example-images"}, {"operator@example.invalid", "other-project", "example-images"}, {"operator@example.invalid", "example-project", "other-images"}} {
		if p.FreshFor(scope[0], scope[1], scope[2], fixedClock()) {
			t.Fatal("scope substitution accepted")
		}
	}
	if p.FreshFor("operator@example.invalid", "example-project", "example-images", p.validUntil) {
		t.Fatal("expired proof accepted")
	}
	original := string(p.JSON())
	p.JSON()[0] = '!'
	if string(p.JSON()) != original {
		t.Fatal("mutable evidence")
	}
	calls := providerCommandLog(t, sdk)
	if len(calls) != 6 {
		t.Fatal("missing effective-policy reread", calls)
	}
	for _, line := range calls[4:] {
		for _, arg := range []string{"--effective", "--account=operator@example.invalid", "--project=example-project", "--format=json"} {
			if !strings.Contains(line, arg) {
				t.Fatal("unscoped policy read", line)
			}
		}
	}
}

func TestTrustedImagePolicyFailureNeverYieldsEvidence(t *testing.T) {
	for _, fault := range []string{"drift", "refusal", "expiry", "clock rollback", "cancel", "invalid scope"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := trustedImagesClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			publisher := "example-images"
			switch fault {
			case "drift":
				scriptResponseSequence(t, sdk, trustedImagesCommand, trustedImagesAllow, strings.Replace(trustedImagesAllow, `{"allValues":"ALLOW"}`, `{"allowedValues":["projects/example-images"]}`, 1))
			case "refusal":
				scriptResponse(t, sdk, trustedImagesCommand, `{"error":"SYNTHETIC_SECRET_VALUE"}`, 1)
			case "cancel":
				cancel()
			case "invalid scope":
				publisher = "--project=other-project"
			case "expiry", "clock rollback":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expiry" {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			p, err := c.ObserveTrustedImagePolicy(ctx, "operator@example.invalid", "example-project", publisher)
			if err == nil || len(p.JSON()) != 0 {
				t.Fatal("failed observation yielded evidence")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("provider error leaked")
			}
			if (fault == "cancel" || fault == "invalid scope") && len(commandLog(t, sdk)) != 0 {
				t.Fatal("invalid request reached provider")
			}
		})
	}
}
