// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func policyReadbackFixture(t *testing.T, mode string) (policyJournalFixture, *ReadClient, string, string) {
	t.Helper()
	f := newPolicyJournalFixture(t, "")
	c, sdk := testReadClient(t, "valid", 5*time.Second)
	if _, _, err := f.execute(context.Background()); err != nil {
		t.Fatal("initial upload", err)
	}
	runtime, err := c.sdkRuntime(context.Background())
	if err != nil {
		t.Fatal("runtime", err)
	}
	// The original upload was made by c; its readback is bound to c.
	f.journal.writeBoundary, f.journal.writeRuntime = c.boundary, runtime
	var metadata map[string]any
	if json.Unmarshal(f.raw, &metadata) != nil {
		t.Fatal("fixture")
	}
	metadata["crc32c_hash"] = metadata["crc32c"]
	delete(metadata, "crc32c")
	delete(metadata, "contentType")
	encode := func(v map[string]any) string { return sdkRecordMetadataFixtureJSON(t, v) }
	before := encode(metadata)
	switch mode {
	case "replacement":
		metadata["generation"] = "125"
	case "metadata-change":
		metadata["metageneration"] = "2"
	case "checksum":
		metadata["crc32c_hash"] = "AAAAAA=="
	case "wrong-name":
		metadata["name"] = "locks/foreign.json"
	case "wrong-bucket":
		metadata["bucket"] = "foreign-control"
	case "missing-meta":
		delete(metadata, "metageneration")
	}
	after := encode(metadata)
	if mode != "replacement" {
		before = after
	}
	// The provider metadata observed before and after the pinned media read.
	f.metadata = filepath.Join(t.TempDir(), "metadata")
	for suffix, raw := range map[string]string{".before": before, ".after": after} {
		if err := os.WriteFile(f.metadata+suffix, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The generation-pinned media read is the original upload's content.
	pinned := objectURL(f.journal.target.Bucket, f.journal.target.Object) + "#124"
	content := string(f.journal.target.Content)
	if mode == "media-corruption" {
		content += " "
	}
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), content, 0)
	return f, c, sdk, filepath.Join(sdk, "metadata-calls")
}
