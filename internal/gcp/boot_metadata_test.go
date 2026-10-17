// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

const zonalKeysFixture = `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","metadata":{"items":"enable-oslogin,ssh-keys"}}`
const zonalCountFixture = `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","metadata":{"items":2}}`

func TestZonalBootMetadataRejectsAmbiguousKeysCountsAndScope(t *testing.T) {
	for _, test := range []struct{ keys, count string }{
		{strings.Replace(zonalKeysFixture, "enable-oslogin,ssh-keys", "startup-script,ssh-keys", 1), zonalCountFixture},
		{zonalKeysFixture, strings.Replace(zonalCountFixture, `"items":2`, `"items":1`, 1)},
		{zonalKeysFixture, strings.Replace(zonalCountFixture, "YWJjZA==", "YWJjZQ==", 1)},
		{strings.Replace(zonalKeysFixture, "us-central1-a", "us-central1-b", 1), zonalCountFixture},
		{strings.Replace(zonalKeysFixture, `"fingerprint":`, `"Fingerprint":`, 1), zonalCountFixture},
		{strings.Replace(zonalKeysFixture, `"items":`, `"Items":`, 1), zonalCountFixture},
		{strings.Replace(zonalKeysFixture, "enable-oslogin,ssh-keys", "ssh-keys,ssh-keys", 1), zonalCountFixture},
		{strings.Replace(zonalKeysFixture, `"enable-oslogin,ssh-keys"`, `null`, 1), zonalCountFixture},
		{zonalKeysFixture, strings.Replace(zonalCountFixture, `"items":2`, `"items":null`, 1)},
	} {
		if _, err := parseZonalBootMetadata([]byte(test.keys), []byte(test.count), "example-project", "us-central1-a"); err == nil {
			t.Fatal("unsafe zonal metadata admitted")
		}
	}
	empty := `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`
	for _, pair := range [][2]string{{zonalKeysFixture, zonalCountFixture}, {empty, empty}} {
		if _, err := parseZonalBootMetadata([]byte(pair[0]), []byte(pair[1]), "example-project", "us-central1-a"); err != nil {
			t.Fatal(err)
		}
	}
}
func TestBootMetadataRepeatsBothScopesAndRefusesDrift(t *testing.T) {
	for _, fault := range []string{"none", "project drift", "zone drift", "count drift", "canceled", "expired", "backward", "provider failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := projectBootClient(t)
			keys, count := zonalKeysFixture, zonalCountFixture
			if fault == "zone drift" {
				keys = strings.Replace(keys, "YWJjZA==", "YWJjZQ==", 1)
				count = strings.Replace(count, "YWJjZA==", "YWJjZQ==", 1)
			}
			if fault == "count drift" {
				count = strings.Replace(count, `"items":2`, `"items":1`, 1)
			}
			if fault != "provider failure" {
				scriptResponseSequence(t, sdk, "compute_project-zonal-metadata_describe", zonalKeysFixture, zonalCountFixture, keys, count)
			}
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "compute_project-info_describe", projectBootFixture, strings.Replace(projectBootFixture, "YWJjZA==", "YWJjZQ==", 1))
			}
			if fault == "expired" || fault == "backward" {
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					if fault == "expired" {
						return fixedClock().Add(bootMetadataEvidenceLifetime)
					}
					return fixedClock().Add(-time.Second)
				}
			}
			if fault == "provider failure" {
				scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", `{"error":"SYNTHETIC_SECRET_VALUE"}`, 1)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			p, err := c.ObserveBootMetadata(ctx, "operator@example.invalid", "example-project", "us-central1-a")
			if fault != "none" {
				if err == nil || p.SHA256() != "" {
					t.Fatal("failed inheritance observation admitted")
				}
				return
			}
			if err != nil || !p.FreshFor("operator@example.invalid", "example-project", "us-central1-a", fixedClock()) {
				t.Fatal(err)
			}
			if p.FreshFor("operator@example.invalid", "example-project", "us-central1-b", fixedClock()) || p.FreshFor("operator@example.invalid", "example-project", "us-central1-a", fixedClock().Add(bootMetadataEvidenceLifetime)) {
				t.Fatal("unbound evidence")
			}
			calls := providerCommandLog(t, sdk)
			if len(calls) != 10 {
				t.Fatal("both complete scopes not repeated", calls)
			}
			for _, line := range calls[4:] {
				if strings.Contains(line, "project-zonal-metadata") && (!strings.Contains(line, "--zone=us-central1-a") || !strings.Contains(line, "metadata.items.list(show=keys)") && !strings.Contains(line, "metadata.items.len()")) {
					t.Fatal("unscoped or value-bearing zonal projection", line)
				}
			}
		})
	}
}
