// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// retentionBucketFake is one protected backup bucket as storage/v1 reports
// it: its creation identity, soft-delete policy and every object generation.
type retentionBucketFake struct {
	name, generation, number string
	created                  time.Time
	objects                  []map[string]any
	content                  map[string][]byte
}

// retentionPreviewProvider serves the home and DR buckets (bucket reads,
// versioned and soft-deleted listings, metadata reads) and the Cloud Storage
// price catalog through the official Go clients; identity reads go to the
// gcloud emulation. It counts reads and records any non-read request.
type retentionPreviewProvider struct {
	next    http.RoundTripper
	buckets map[string]*retentionBucketFake
	page    json.RawMessage

	mu        sync.Mutex
	bucketGet map[string]int
	listings  map[string]int
	reads     int
	pricing   int
	mutations []string
}

func (p *retentionPreviewProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	billing := r.URL.Host == "cloudbilling.googleapis.com"
	var bucket *retentionBucketFake
	rest, isStorage := strings.CutPrefix(r.URL.Path, "/storage/v1/b/")
	if r.URL.Host == "storage.googleapis.com" && isStorage {
		name, _, _ := strings.Cut(rest, "/")
		bucket = p.buckets[name]
	}
	if !billing && bucket == nil {
		if r.Method != http.MethodGet && !(r.URL.Host == "oauth2.googleapis.com" && r.URL.Path == "/token") && !strings.HasSuffix(r.URL.Path, ":getIamPolicy") && !strings.HasSuffix(r.URL.Path, ":testIamPermissions") && !strings.HasSuffix(r.URL.Path, ":getEffectiveOrgPolicy") {
			p.mu.Lock()
			p.mutations = append(p.mutations, r.Method+" "+r.URL.Host+r.URL.Path)
			p.mu.Unlock()
		}
		return p.next.RoundTrip(r)
	}
	respond := func(status int, body any) (*http.Response, error) {
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil
	}
	if r.Header.Get("Authorization") != "Bearer fictional-access" {
		return respond(401, compositeGoogleError(401, "missing credentials"))
	}
	if r.Method != http.MethodGet {
		p.mu.Lock()
		p.mutations = append(p.mutations, r.Method+" "+r.URL.Host+r.URL.Path)
		p.mu.Unlock()
		return respond(403, compositeGoogleError(403, "retention provider is read-only"))
	}
	if latency := time.Duration(liveEmulationLatencyNanos.Load()); latency > 0 {
		liveCountRequest(r)
		if !liveTimingsDelay(r.Context(), latency) {
			return nil, r.Context().Err()
		}
	}
	q := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	if billing {
		if r.URL.Path != "/v1/"+pricing.StorageCatalogService+"/skus" || q.Get("pageToken") != "" {
			return respond(404, compositeGoogleError(404, "unknown catalog page"))
		}
		p.pricing++
		return respond(200, p.page)
	}
	base := "/storage/v1/b/" + bucket.name
	switch {
	case r.URL.Path == base:
		p.bucketGet[bucket.name]++
		return respond(200, map[string]any{"kind": "storage#bucket", "name": bucket.name, "projectNumber": bucket.number, "generation": bucket.generation, "metageneration": "1", "timeCreated": bucket.created.Format(time.RFC3339Nano), "location": "US-CENTRAL1", "locationType": "region", "storageClass": "STANDARD", "versioning": map[string]any{"enabled": true}, "softDeletePolicy": map[string]any{"retentionDurationSeconds": "604800", "effectiveTime": bucket.created.Format(time.RFC3339Nano)}})
	case r.URL.Path == base+"/o":
		soft := q.Get("softDeleted") == "true"
		if q.Get("pageToken") != "" || q.Get("versions") != fmt.Sprint(!soft) {
			return respond(400, compositeGoogleError(400, "unreviewed listing"))
		}
		p.listings[bucket.name]++
		items := []any{}
		for _, o := range bucket.objects {
			if (o["softDeleteTime"] != nil) == soft {
				items = append(items, o)
			}
		}
		return respond(200, map[string]any{"kind": "storage#objects", "items": items})
	}
	name := strings.TrimPrefix(r.URL.Path, base+"/o/")
	for _, o := range bucket.objects {
		if o["name"] != name || o["generation"] != q.Get("generation") || o["softDeleteTime"] != nil || o["timeDeleted"] != nil {
			continue
		}
		if q.Get("alt") == "media" {
			data := bucket.content[name]
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/octet-stream"}}, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
		}
		p.reads++
		return respond(200, o)
	}
	return respond(404, compositeGoogleError(404, "no such object generation"))
}

// runRetentionPreviewSDK previews backup retention and storage cost of a
// completed deployment through the production Go-client boundary: two
// completed PBM backups, their data and an oplog chunk in the home bucket, a
// noncurrent and a soft-deleted generation, and the DR copy.
func runRetentionPreviewSDK(t *testing.T, count int, fault string) {
	t.Helper()
	now := time.Now().UTC()
	// The deployment completed 40 hours ago: its buckets predate every object.
	// Backups are 6 hours apart, closer when many must fit in 36 hours.
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", now.Add(-40*time.Hour).Format(time.RFC3339Nano))
	spacing := min(6*time.Hour, 36*time.Hour/time.Duration(count))
	dir, op, _ := retentionRecordsFixture(t)
	records, err := readRetentionRecords(dir, op, now)
	if err != nil {
		t.Fatal("retention records fixture", err)
	}
	client, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	client.clock = time.Now
	// The production client's evidence and price-quote lifetimes.
	client.evidenceTTL = observation.MaxEvidenceLifetime
	client.pricingTTL = observation.MaxPricingEvidenceLifetime
	number := records.targets[0].ProjectNumber
	scriptResponse(t, sdk, "projects_describe", `{"projectId":"`+records.targets[0].Project+`","projectNumber":"`+number+`","lifecycleState":"ACTIVE"}`, 0)
	var skus []map[string]any
	storageCostCatalog(t, func(s []map[string]any) []map[string]any { skus = s; return s })
	page, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	provider := &retentionPreviewProvider{next: client.googleIdentity.base, buckets: map[string]*retentionBucketFake{}, page: page, bucketGet: map[string]int{}, listings: map[string]int{}}
	for _, target := range records.targets {
		created, err := time.Parse(time.RFC3339Nano, target.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		provider.buckets[target.Bucket] = &retentionBucketFake{name: target.Bucket, generation: target.Generation, number: target.ProjectNumber, created: created, content: map[string][]byte{}}
	}
	home, dr := provider.buckets[records.targets[0].Bucket], provider.buckets[records.targets[1].Bucket]
	generation := int64(1790000000004000)
	add := func(b *retentionBucketFake, name string, data []byte, at time.Time, extra map[string]any) {
		generation++
		o := map[string]any{"kind": "storage#object", "bucket": b.name, "name": name, "size": fmt.Sprint(len(data)), "crc32c": restoreReviewCRC(data), "generation": fmt.Sprint(generation), "metageneration": "1", "timeCreated": at.UTC().Format(time.RFC3339Nano), "storageClass": "STANDARD"}
		for k, v := range extra {
			o[k] = v
		}
		b.objects = append(b.objects, o)
		if extra == nil {
			b.content[name] = data
		}
	}
	prefix := records.prefix
	var names []string
	for i := range count {
		start := now.Add(time.Duration(i-count) * spacing).Truncate(time.Second)
		oid := bson.NewObjectIDFromTimestamp(start)
		var m retentionPBMMetadata
		m.Type, m.OPID, m.Name, m.Compression, m.Size, m.Uncompressed = "logical", oid.Hex(), "ctrldb-"+oid.Hex(), "s2", 4096, 8192
		m.PBMVersion, m.MongoVersion, m.FCV, m.Status = "2.15.0", "8.0.32", "8.0", "done"
		m.Start, m.Completed = start.Unix(), start.Add(time.Minute).Unix()
		m.First, m.Last = retentionPBMTime{uint32(start.Unix()) + 5, 1}, retentionPBMTime{uint32(start.Unix()) + 50, 3}
		m.Store.Type, m.Store.GCS.Bucket, m.Store.GCS.Prefix = "gcs", home.name, prefix
		m.Replsets = []retentionPBMMember{{Name: records.replica, Node: records.member, PBMVersion: "2.15.0", MongoVersion: "8.0.32", Status: "done", Start: m.Start, Completed: m.Completed, First: m.First, Last: m.Last}}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if fault == "malformed-middle" && i == count/2 {
			// Consistent size and checksum, unparseable contents.
			raw = []byte(`{"name":"` + m.Name + `",`)
		}
		data := bytes.Repeat([]byte{byte('a' + i)}, 4096)
		add(home, prefix+"/"+m.Name+"/"+records.replica+"/metadata.json", data, start.Add(30*time.Second), nil)
		add(home, prefix+"/"+m.Name+".pbm.json", raw, start.Add(2*time.Minute), nil)
		add(dr, prefix+"/"+m.Name+".pbm.json", raw, start.Add(3*time.Minute), nil)
		names = append(names, m.Name)
	}
	chunk := now.Add(-3 * time.Hour).Truncate(time.Second)
	add(home, prefix+"/pbmPitr/"+records.replica+"/"+chunk.Format("20060102")+"/"+chunk.Format("20060102150405")+"-1."+chunk.Add(10*time.Minute).Format("20060102150405")+"-2.oplog.s2", bytes.Repeat([]byte("o"), 2048), chunk.Add(10*time.Minute), nil)
	add(home, prefix+"/historical-object", []byte("older"), now.Add(-30*time.Hour), map[string]any{"timeDeleted": now.Add(-2 * time.Hour).Format(time.RFC3339Nano)})
	add(home, prefix+"/removed-object", []byte("removed"), now.Add(-30*time.Hour), map[string]any{"timeDeleted": now.Add(-2 * time.Hour).Format(time.RFC3339Nano), "softDeleteTime": now.Add(-2 * time.Hour).Format(time.RFC3339Nano), "hardDeleteTime": now.Add(5 * 24 * time.Hour).Format(time.RFC3339Nano)})
	for _, b := range []*retentionBucketFake{home, dr} {
		sort.SliceStable(b.objects, func(i, j int) bool { return b.objects[i]["name"].(string) < b.objects[j]["name"].(string) })
	}
	client.googleIdentity.base = provider

	started := time.Now()
	report, err := client.PreviewRetention(context.Background(), RetentionOptions{Directory: dir, ApplyOperationID: op, ForecastSeconds: 2592000, NewBytesPerBucket: 1 << 30})
	t.Logf("retention preview took %s (bucket reads %v, listings %v, metadata reads %d, catalog pages %d)", time.Since(started).Round(time.Millisecond), provider.bucketGet, provider.listings, provider.reads, provider.pricing)
	if len(provider.mutations) != 0 {
		t.Fatal("retention preview sent a mutation", provider.mutations)
	}
	if fault == "malformed-middle" {
		// The first unparseable metadata refuses the preview and stops
		// dispatching further reads.
		if err == nil || !strings.Contains(err.Error(), "retention preview step 5") || provider.reads >= count {
			t.Fatal("malformed metadata accepted, refusal unnamed or reads not stopped", err, provider.reads)
		}
		return
	}
	if err != nil {
		t.Fatal("retention preview", err)
	}
	if elapsed := time.Since(started); elapsed >= observation.MaxEvidenceLifetime {
		t.Fatal("preview outside its observation", elapsed)
	}
	if !report.FreshAt(time.Now()) || report.DeletionAuthorized || len(report.Buckets) != 2 || report.Buckets[0].Name != home.name || report.Buckets[1].Name != dr.name {
		t.Fatal("report not fresh or not bound to the original pair", report.Buckets)
	}
	if len(report.Preview.Backups) != count || len(report.Preview.Chunks) != 1 {
		t.Fatal("PBM backups and oplog chunk not classified", len(report.Preview.Backups), len(report.Preview.Chunks), report.UnclassifiedLiveObjects)
	}
	for _, b := range report.Preview.Backups {
		if !slices.Contains(names, b.Backup.Name) {
			t.Fatal("backup identity", b.Backup.Name)
		}
	}
	if report.Preview.Backups[0].Backup.Name == report.Preview.Backups[1].Backup.Name {
		t.Fatal("duplicate backup")
	}
	h := report.Buckets[0]
	if h.NoncurrentBytes != int64(len("older")) || h.SoftDeletedBytes != int64(len("removed")) || !h.SoftDeletedComplete || h.ForecastMicros == nil || report.Buckets[1].ForecastMicros == nil {
		t.Fatal("billed states or forecast", h)
	}
	// Each bucket is observed twice (before and after classification), and
	// each observation reads the bucket twice and lists live/noncurrent and
	// soft-deleted generations; both completed backups' metadata is read.
	for _, b := range []*retentionBucketFake{home, dr} {
		if provider.bucketGet[b.name] != 4 || provider.listings[b.name] != 4 {
			t.Fatal("bucket not observed in two complete passes", b.name, provider.bucketGet[b.name], provider.listings[b.name])
		}
	}
	if provider.reads != count || provider.pricing != 2 {
		t.Fatal("metadata or catalog reads", provider.reads, provider.pricing)
	}
}

func TestRetentionPreviewThroughSDK(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
	}{{"two-backups", 2}, {"400-backups", 400}, {"malformed-middle", 400}} {
		t.Run(tc.name, func(t *testing.T) { runRetentionPreviewSDK(t, tc.count, tc.name) })
	}
}

// The retention preview of 400 backups at live provider speeds: it must
// finish inside its own ten-minute observation bound (one metadata read at a
// time, about 3 s each, would take about 20 minutes).
func TestRetentionPreviewWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runRetentionPreviewSDK(t, 400, "none")
}
