// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func restoreTestTarget(kind string) restoreStorageTarget {
	t := restoreStorageTarget{Account: "operator@example.com", Project: "example-project", Kind: kind, Bucket: "home-bucket", Prefix: "backups/run-1/"}
	switch kind {
	case "object":
		t.Name, t.Generation = "backups/run-1/meta.json", "1700000000000001"
	case "copy":
		t.Name, t.Generation, t.Destination = "backups/run-1/data.tar", "1700000000000002", "example-ctrldb-rst0123abcd"
	case "bucket":
		t.Bucket, t.Prefix, t.Location, t.Labels = "example-ctrldb-rst0123abcd", "", "us-central1", map[string]string{"managed_by": "ctrldb"}
	case "grant":
		t.Bucket, t.Prefix, t.Member = "example-ctrldb-rst0123abcd", "", "serviceAccount:ctrldb-rst-0123abcd@example-project.iam.gserviceaccount.com"
	}
	return t
}

const restoreTestObject = `{"bucket":"home-bucket","name":"backups/run-1/meta.json","size":"5","crc32c":"AAAA","generation":"1700000000000001","timeCreated":"2026-11-29T09:00:00Z","md5Hash":"dropped"}`

func TestGoogleRestoreStorageReadsMatchTheProgram(t *testing.T) {
	t.Run("objects", func(t *testing.T) {
		target := restoreTestTarget("objects")
		reader, requests, _ := drTransferReaderFixture(t, []drReply{
			{200, `{"items":[{"bucket":"home-bucket","name":"backups/run-1/b","size":"2","crc32c":"B","generation":"2","timeCreated":"2026-11-29T09:00:00Z"}],"nextPageToken":"n"}`},
			{200, `{"items":[{"bucket":"home-bucket","name":"backups/run-1/a","size":"0","crc32c":"A","generation":"1","timeCreated":"2026-11-29T08:00:00Z"}]}`},
		})
		raw, err := reader.restoreStorage(context.Background(), target)
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Schema != "RestoreStorageV1" || !sameRestoreTarget(reply.restoreStorageTarget, target) || len(reply.Objects) != 2 || reply.Objects[0].Name != "backups/run-1/a" || !reply.Objects[1].validIn("home-bucket", target.Prefix) {
			t.Fatalf("%s %v", raw, err)
		}
		q := (*requests)[0].URL.Query()
		if (*requests)[0].URL.Path != "/storage/v1/b/home-bucket/o" || q.Get("prefix") != target.Prefix || q.Get("maxResults") != "1000" || (*requests)[1].URL.Query().Get("pageToken") != "n" {
			t.Fatal("listing changed", (*requests)[0].URL)
		}
	})
	t.Run("object", func(t *testing.T) {
		target := restoreTestTarget("object")
		reader, requests, _ := drTransferReaderFixture(t, []drReply{{200, restoreTestObject}, {200, "hello"}})
		raw, err := reader.restoreStorage(context.Background(), target)
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Object == nil || reply.Object.Size != "5" || reply.Content != base64.StdEncoding.EncodeToString([]byte("hello")) {
			t.Fatalf("%s %v", raw, err)
		}
		meta, media := (*requests)[0].URL, (*requests)[1].URL
		if meta.Path != "/storage/v1/b/home-bucket/o/backups/run-1/meta.json" || meta.Query().Get("generation") != target.Generation || meta.Query().Get("alt") == "media" || media.Query().Get("alt") != "media" || media.Query().Get("generation") != target.Generation {
			t.Fatal("object reads changed", meta, media)
		}
	})
	for name, replies := range map[string][]drReply{
		"foreign listing":    {{200, `{"items":[{"bucket":"other","name":"backups/run-1/a","size":"1","crc32c":"A","generation":"1","timeCreated":"t"}]}`}},
		"listing no crc":     {{200, `{"items":[{"bucket":"home-bucket","name":"backups/run-1/a","size":"1","generation":"1","timeCreated":"t"}]}`}},
		"repeated token":     {{200, `{"nextPageToken":"x"}`}, {200, `{"nextPageToken":"x"}`}},
		"other generation":   {{200, strings.Replace(restoreTestObject, "1700000000000001", "1700000000000009", 1)}},
		"oversized object":   {{200, strings.Replace(restoreTestObject, `"size":"5"`, `"size":"2000000"`, 1)}},
		"short object read":  {{200, restoreTestObject}, {200, "hell"}},
		"object read denied": {{403, `{"error":{"code":403}}`}},
	} {
		t.Run(name, func(t *testing.T) {
			kind := "object"
			if strings.Contains(name, "listing") || name == "repeated token" {
				kind = "objects"
			}
			reader, _, _ := drTransferReaderFixture(t, replies)
			if raw, err := reader.restoreStorage(context.Background(), restoreTestTarget(kind)); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}

func TestGoogleRestoreStorageMutationsDispatchOnce(t *testing.T) {
	t.Run("bucket", func(t *testing.T) {
		target := restoreTestTarget("bucket")
		reader, requests, bodies := drTransferReaderFixture(t, []drReply{{200, `{"name":"example-ctrldb-rst0123abcd","generation":"1800000000000001","location":"US-CENTRAL1"}`}})
		raw, err := reader.restoreStorage(context.Background(), target)
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || len(reply.Created) == 0 || len(*requests) != 1 || (*requests)[0].Method != http.MethodPost || (*requests)[0].URL.Query().Get("project") != "example-project" {
			t.Fatalf("%s %v", raw, err)
		}
		var sent map[string]any
		if json.Unmarshal([]byte((*bodies)[0]), &sent) != nil || sent["location"] != "US-CENTRAL1" || sent["storageClass"] != "STANDARD" || sent["softDeletePolicy"].(map[string]any)["retentionDurationSeconds"] != "0" || sent["iamConfiguration"].(map[string]any)["publicAccessPrevention"] != "enforced" || sent["labels"].(map[string]any)["managed_by"] != "ctrldb" {
			t.Fatalf("bucket body %s", (*bodies)[0])
		}
	})
	t.Run("grant", func(t *testing.T) {
		target := restoreTestTarget("grant")
		reader, requests, bodies := drTransferReaderFixture(t, []drReply{
			{200, `{"kind":"storage#policy","resourceId":"projects/_/buckets/example-ctrldb-rst0123abcd","version":1,"etag":"CAE=","bindings":[{"role":"roles/storage.legacyBucketOwner","members":["projectOwner:example-project"]}]}`},
			{200, `{"etag":"CAI=","version":3,"bindings":[]}`},
		})
		raw, err := reader.restoreStorage(context.Background(), target)
		if err != nil || !strings.Contains(string(raw), `"policy":{"bindings":[],"etag":"CAI=","version":3}`) {
			t.Fatalf("%s %v", raw, err)
		}
		if (*requests)[0].Method != http.MethodGet || (*requests)[0].URL.Query().Get("optionsRequestedPolicyVersion") != "3" || (*requests)[1].Method != http.MethodPut {
			t.Fatal("grant requests changed")
		}
		want := `{"bindings":[{"members":["projectOwner:example-project"],"role":"roles/storage.legacyBucketOwner"},{"members":["` + target.Member + `"],"role":"roles/storage.objectAdmin"}],"etag":"CAE=","version":3}`
		var sent any
		_ = json.Unmarshal([]byte((*bodies)[1]), &sent)
		if got, _ := json.Marshal(sent); string(got) != want {
			t.Fatalf("grant body %s", got)
		}
	})
	t.Run("grant refuses unreviewed policy", func(t *testing.T) {
		reader, requests, _ := drTransferReaderFixture(t, []drReply{{200, `{"etag":"CAE=","bindings":[{"role":"roles/storage.admin","members":["user:x@example.com"]}]}`}})
		if raw, err := reader.restoreStorage(context.Background(), restoreTestTarget("grant")); err == nil || len(*requests) != 1 {
			t.Fatalf("accepted %s", raw)
		}
	})
	t.Run("copy", func(t *testing.T) {
		target := restoreTestTarget("copy")
		resource := `{"bucket":"example-ctrldb-rst0123abcd","name":"backups/run-1/data.tar","size":"9","crc32c":"C","generation":"5","timeCreated":"2026-11-29T10:00:00Z"}`
		reader, requests, bodies := drTransferReaderFixture(t, []drReply{{200, `{"done":false,"rewriteToken":"tok"}`}, {200, `{"done":true,"resource":` + resource + `}`}})
		raw, err := reader.restoreStorage(context.Background(), target)
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Copy == nil || !reply.Copy.validIn(target.Destination, target.Prefix) {
			t.Fatalf("%s %v", raw, err)
		}
		first, second := (*requests)[0].URL, (*requests)[1].URL
		if first.Path != "/storage/v1/b/home-bucket/o/backups/run-1/data.tar/rewriteTo/b/example-ctrldb-rst0123abcd/o/backups/run-1/data.tar" || first.Query().Get("ifGenerationMatch") != "0" || first.Query().Get("sourceGeneration") != target.Generation || first.Query().Has("rewriteToken") || second.Query().Get("rewriteToken") != "tok" || (*bodies)[0] != "{}\n" && (*bodies)[0] != "{}" {
			t.Fatal("rewrite changed", first, (*bodies)[0])
		}
	})
	t.Run("copy uncertain", func(t *testing.T) {
		reader, _, _ := drTransferReaderFixture(t, []drReply{{503, `{"error":{"code":503}}`}})
		raw, err := reader.restoreStorage(context.Background(), restoreTestTarget("copy"))
		if err == nil || string(raw) != `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"RestoreStorageFailureV1"}` {
			t.Fatalf("uncertain copy %s %v", raw, err)
		}
	})
}

// PBM names data files after their collections, so a listing, a read and a
// copy must carry any printable name to the provider unchanged.
func TestGoogleRestoreStorageKeepsUnusualCollectionNames(t *testing.T) {
	for _, file := range []string{"application.odd/name x.s2", "application.50% off? #1+é&%2F=.s2"} {
		name := "backups/run-1/rs0/" + file
		encoded, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		object := func(bucket string) string {
			return `{"bucket":"` + bucket + `","name":` + string(encoded) + `,"size":"5","crc32c":"AAAA","generation":"1700000000000001","timeCreated":"2026-11-29T09:00:00Z"}`
		}
		listing := restoreTestTarget("objects")
		reader, _, _ := drTransferReaderFixture(t, []drReply{{200, `{"items":[` + object("home-bucket") + `]}`}})
		raw, err := reader.restoreStorage(t.Context(), listing)
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || len(reply.Objects) != 1 || reply.Objects[0].Name != name || !reply.Objects[0].validIn("home-bucket", listing.Prefix) {
			t.Fatalf("listing %q: %s %v", name, raw, err)
		}
		target := restoreTestTarget("object")
		target.Name = name
		reader, requests, _ := drTransferReaderFixture(t, []drReply{{200, object("home-bucket")}, {200, "hello"}})
		if raw, err := reader.restoreStorage(t.Context(), target); err != nil || (*requests)[1].URL.Path != "/storage/v1/b/home-bucket/o/"+name {
			t.Fatalf("read %q: %s %v", name, raw, err)
		}
		target = restoreTestTarget("copy")
		target.Name = name
		reader, requests, _ = drTransferReaderFixture(t, []drReply{{200, `{"done":true,"resource":` + object(target.Destination) + `}`}})
		if raw, err := reader.restoreStorage(t.Context(), target); err != nil || (*requests)[0].URL.Path != "/storage/v1/b/home-bucket/o/"+name+"/rewriteTo/b/"+target.Destination+"/o/"+name {
			t.Fatalf("copy %q: %s %v", name, raw, err)
		}
	}
	for _, name := range []string{"backups/run-1/a\nb", "backups/run-1/a\x00b", "backups/run-1/../other", "backups/run-2/a"} {
		target := restoreTestTarget("object")
		target.Name = name
		if target.valid() {
			t.Fatalf("accepted %q", name)
		}
	}
}
