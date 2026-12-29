// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import "testing"

func TestBackupSchedulerLocationRequiresProviderCapability(t *testing.T) {
	for _, raw := range []string{`[{"locationId":"us-central1"}]`, `[{"locationId":"europe-west4"},{"locationId":"us-central1"}]`} {
		if err := requireBackupSchedulerLocation([]byte(raw), "us-central1"); err != nil {
			t.Fatal(err)
		}
	}
	// Another valid region must work without a source-code allowlist update.
	if err := requireBackupSchedulerLocation([]byte(`[{"locationId":"asia-south2"}]`), "asia-south2"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`[]`, `null`, `{}`, `[{"locationId":"europe-west4"}]`, `[{"locationId":"us-central1"},{"locationId":"us-central1"}]`, `[{"locationId":"us-central1","LocationId":"foreign"}]`, `[{"LocationId":"us-central1"}]`, `[{"locationId":null}]`, `[{"locationId":"us-central1","extra":true}]`, `[{"locationId":"../us-central1"}]`, `[{"locationId":"us-central1","locationId":"us-central1"}]`, `[{"locationId":"us-central1"}] {}`} {
		if requireBackupSchedulerLocation([]byte(raw), "us-central1") == nil {
			t.Fatal("invalid capability accepted", raw)
		}
	}
}
