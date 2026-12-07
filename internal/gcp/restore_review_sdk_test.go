// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// restoreReviewProvider is the synthetic provider of a restore review's home
// backup bucket objects and Compute price catalog, answered through the
// official Go clients. Every other request (identity, inventory, boot image
// and metadata reads) goes to the gcloud emulation. It counts its reads and
// records any request that is not a read.
type restoreReviewProvider struct {
	next    http.RoundTripper
	bucket  string
	prefix  string
	objects []RestoreObject
	content map[string][]byte
	pages   map[string]json.RawMessage

	mu        sync.Mutex
	listings  int
	reads     int
	media     int
	pricing   int
	mutations []string
}

func (p *restoreReviewProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	objects := "/storage/v1/b/" + p.bucket + "/o"
	// Without its own catalog pages the price catalog goes to the next provider.
	billing := r.URL.Host == "cloudbilling.googleapis.com" && p.pages != nil
	storage := r.URL.Host == "storage.googleapis.com" && (r.URL.Path == objects || strings.HasPrefix(r.URL.Path, objects+"/"))
	if !billing && !storage {
		// Reads: GET, IAM policy, permission and effective org-policy reads, and
		// the token exchange.
		if r.Method != http.MethodGet && !(r.URL.Host == "oauth2.googleapis.com" && r.URL.Path == "/token") && !strings.HasSuffix(r.URL.Path, ":getIamPolicy") && !strings.HasSuffix(r.URL.Path, ":testIamPermissions") && !strings.HasSuffix(r.URL.Path, "iam:troubleshoot") && !strings.HasSuffix(r.URL.Path, ":getEffectiveOrgPolicy") {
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
		return respond(403, compositeGoogleError(403, "restore review provider is read-only"))
	}
	// Live-timings tests delay every request like the live provider.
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
		m := billingSKUPath.FindStringSubmatch(r.URL.Path)
		if m == nil {
			return respond(404, compositeGoogleError(404, "unknown catalog"))
		}
		page, ok := p.pages["services/"+m[1]]
		if !ok || q.Get("pageToken") != "" {
			return respond(404, compositeGoogleError(404, "unknown catalog page"))
		}
		p.pricing++
		return respond(200, page)
	}
	item := func(o RestoreObject) map[string]any {
		return map[string]any{"kind": "storage#object", "bucket": o.Bucket, "name": o.Name, "size": o.Size, "crc32c": o.CRC32C, "generation": o.Generation, "metageneration": "1", "storageClass": "STANDARD", "timeCreated": o.TimeCreated.Format(time.RFC3339Nano)}
	}
	if r.URL.Path == objects {
		if q.Get("prefix") != p.prefix || q.Get("pageToken") != "" {
			return respond(400, compositeGoogleError(400, "unreviewed listing"))
		}
		p.listings++
		items := []any{}
		for _, o := range p.objects {
			items = append(items, item(o))
		}
		return respond(200, map[string]any{"kind": "storage#objects", "items": items})
	}
	name := strings.TrimPrefix(r.URL.Path, objects+"/")
	for _, o := range p.objects {
		if o.Name != name || q.Get("generation") != o.Generation {
			continue
		}
		if q.Get("alt") == "media" {
			p.media++
			data := p.content[o.Name]
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/octet-stream"}, "X-Goog-Generation": []string{o.Generation}}, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
		}
		p.reads++
		return respond(200, item(o))
	}
	return respond(404, compositeGoogleError(404, "no such object generation"))
}

func restoreReviewCRC(data []byte) string {
	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	return base64.StdEncoding.EncodeToString(sum[:])
}

type restoreReviewSDKFixture struct {
	client    *ReadClient
	provider  *restoreReviewProvider
	directory control.StateDirectory
	approval  control.DeploymentApproval
	target    provision.RestoreTarget
	operation string
	chosen    RestoreObject
	lastWrite uint32
	copyBytes int64
}

// restoreReviewFixture writes the records of a completed apply (approval with
// its reviewed plan and cost, terminal completion, enrolled guest identity and
// verified home backup bucket) and scripts a provider holding that deployment:
// its network and both subnets, its prerequisite identities, enabled APIs, the
// reviewed boot image and metadata, three backups in the home bucket (the
// newest failed) with data and oplog objects, and the Compute price catalog.
func restoreReviewFixture(t *testing.T) restoreReviewSDKFixture {
	t.Helper()
	now := time.Now().UTC()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", now.Format(time.RFC3339Nano))
	p, parts, _, at := deploymentCostPartsFixtureConfigured(t, true, testBootstrapReview(), 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	review, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDeploymentCostApproval(p, "op-1111111111111111", review.Account, review.Project, review.DocumentSHA256, cost, backupHash(cost), at)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Manifest     json.RawMessage
		PricingShape observation.MachineType
	}
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("plan fixture")
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	source, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	operation := "op-2222222222222222"
	target, err := provision.DeriveRestoreTarget(source, operation)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Spec struct {
			GCP struct {
				Subnet              string `json:"subnet"`
				NetworkProvisioning struct {
					CIDR string `json:"cidr"`
				} `json:"networkProvisioning"`
			} `json:"gcp"`
			PBM struct {
				Bucket       string `json:"bucket"`
				Prefix       string `json:"prefix"`
				Verification struct {
					Network struct {
						Subnet string `json:"subnet"`
						CIDR   string `json:"cidr"`
					} `json:"network"`
				} `json:"verification"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(wire.Manifest, &manifest) != nil || manifest.Spec.PBM.Bucket == "" || manifest.Spec.PBM.Prefix == "" {
		t.Fatal("manifest backup bucket")
	}
	c := target.Configuration
	if c.MachineType() != wire.PricingShape.Name || c.Zone() != source.Zone() || c.Subnet() != manifest.Spec.PBM.Verification.Network.Subnet {
		t.Fatal("restore target left the reviewed shape, zone or restore subnet", c.MachineType(), c.Subnet())
	}

	// The completed apply's own records.
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0700) != nil {
		t.Fatal("state directory")
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, value any) {
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(filepath.Join(local, name), raw, 0600) != nil {
			t.Fatal(name)
		}
	}
	applyOp := approval.Scope().OperationID
	gate := "deployment-storage-admission-" + applyOp
	put("deployment-approval-"+applyOp+".json", json.RawMessage(approval.JSON()))
	put(gate+".deployment-terminal-result.json", DeploymentCompletion{Schema: "DeploymentCompletionV1", OperationID: applyOp, CompletedAt: at.Add(-time.Hour)})
	put("deployment-host-enrollment-"+applyOp+".guest.json", hosttransport.GuestIdentity{Hostname: source.Instance() + "." + source.Zone() + ".c.example.internal", Instance: source.Instance()})
	put("deployment-backup-"+applyOp+"-backup.verified.json", struct {
		Schema string
		Proof  any
	}{"DeploymentBackupVerifiedV1", struct {
		Result struct{ Bucket control.BucketDescriptor }
	}{struct{ Bucket control.BucketDescriptor }{control.BucketDescriptor{Identity: control.BucketIdentity{Name: manifest.Spec.PBM.Bucket}, Generation: 1790000000000001}}}})
	number, err := approval.ReviewedProjectNumber()
	if err != nil {
		t.Fatal(err)
	}

	// The provider: identity, inventory, boot image and metadata from the
	// emulated gcloud fixture.
	client, sdk, _, _ := publicBootSourceClient(t)
	client.clock = time.Now
	// The production client's evidence and price-quote lifetimes.
	client.evidenceTTL = observation.MaxEvidenceLifetime
	client.pricingTTL = observation.MaxPricingEvidenceLifetime
	scriptResponse(t, sdk, "projects_describe", `{"projectId":"`+c.Project()+`","projectNumber":"`+number+`","lifecycleState":"ACTIVE"}`, 0)
	scriptRestoreReviewInventory(t, sdk, c, wire.PricingShape, manifest.Spec.GCP.Subnet, manifest.Spec.GCP.NetworkProvisioning.CIDR, manifest.Spec.PBM.Verification.Network.Subnet, manifest.Spec.PBM.Verification.Network.CIDR)

	provider := &restoreReviewProvider{next: client.googleIdentity.base, bucket: manifest.Spec.PBM.Bucket, prefix: manifest.Spec.PBM.Prefix + "/", content: map[string][]byte{}, pages: refreshedCostPages(t, parts)}
	chosen, lastWrite, total := addRestoreReviewBackups(provider, manifest.Spec.PBM.Prefix, now)
	client.googleIdentity.base = provider
	return restoreReviewSDKFixture{client: client, provider: provider, directory: directory, approval: approval, target: target, operation: operation, chosen: chosen, lastWrite: lastWrite, copyBytes: total}
}

// addRestoreReviewBackups puts in the home bucket two completed backups, a
// newer failed one, their data and the oplog slices; it returns the newest
// completed backup's metadata object, its last write and the bytes to copy.
func addRestoreReviewBackups(provider *restoreReviewProvider, prefix string, now time.Time) (chosen RestoreObject, lastWrite uint32, total int64) {
	created := now.Add(-2 * time.Hour).Truncate(time.Second)
	add := func(name string, data []byte, generation int64, at time.Time) RestoreObject {
		o := RestoreObject{Bucket: provider.bucket, Name: prefix + "/" + name, Size: fmt.Sprint(len(data)), CRC32C: restoreReviewCRC(data), Generation: fmt.Sprint(generation), TimeCreated: at.UTC()}
		provider.objects = append(provider.objects, o)
		provider.content[o.Name] = data
		return o
	}
	for i, status := range []string{"done", "done", "error"} {
		at := created.Add(time.Duration(i) * 30 * time.Minute)
		oid := bson.NewObjectIDFromTimestamp(at)
		name := "ctrldb-" + oid.Hex()
		write := uint32(at.Add(5 * time.Minute).Unix())
		meta, _ := json.Marshal(map[string]any{"name": name, "opid": oid.Hex(), "type": "logical", "status": status, "last_write_ts": map[string]uint32{"T": write, "I": 1}})
		data := bytes.Repeat([]byte{byte('a' + i)}, 4096)
		o := add(name+".pbm.json", meta, 1790000000001000+int64(i), at.Add(6*time.Minute))
		add(name+"/rs0/data.s2", data, 1790000000002000+int64(i), at.Add(5*time.Minute))
		total += int64(len(meta) + len(data))
		if i == 1 {
			chosen, lastWrite = o, write
		}
	}
	oplog := bytes.Repeat([]byte("o"), 1024)
	add("pbmPitr/rs0/"+created.Format("20060102")+"/"+created.Format("150405")+".oplog.s2", oplog, 1790000000003000, created.Add(90*time.Minute))
	total += int64(len(oplog))
	sortRestoreObjects(provider.objects)
	return chosen, lastWrite, total
}

// scriptRestoreReviewInventory answers the restore review's provider
// inventory for target configuration c: its region, zone, machine type,
// network and both subnets, the prerequisite identities and enabled APIs,
// and no other resources of the listed kinds.
func scriptRestoreReviewInventory(t *testing.T, sdk string, c config.ProvisioningConfiguration, shape observation.MachineType, appSubnet, appCIDR, restoreSubnet, restoreCIDR string) {
	t.Helper()
	compute := "https://compute.googleapis.com/compute/v1/projects/" + c.Project()
	region := compute + "/regions/" + c.Region()
	zone := compute + "/zones/" + c.Zone()
	rows := func(values ...map[string]any) string {
		raw, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	scriptResponse(t, sdk, "compute_regions_list", rows(map[string]any{"name": c.Region(), "status": "UP", "selfLink": region}), 0)
	scriptResponse(t, sdk, "compute_zones_list", rows(map[string]any{"name": c.Zone(), "region": region, "status": "UP", "selfLink": zone}), 0)
	scriptResponse(t, sdk, "compute_machine-types_list", rows(map[string]any{"name": shape.Name, "zone": zone, "guestCpus": shape.GuestCPUs, "memoryMb": shape.MemoryMiB, "isSharedCpu": false, "selfLink": zone + "/machineTypes/" + shape.Name}), 0)
	scriptResponse(t, sdk, "compute_networks_list", rows(map[string]any{"name": c.Network(), "selfLink": compute + "/global/networks/" + c.Network()}), 0)
	subnet := func(name, cidr string) map[string]any {
		row := map[string]any{"name": name, "region": region, "selfLink": region + "/subnetworks/" + name}
		if cidr != "" {
			row["ipCidrRange"] = cidr
		}
		return row
	}
	scriptResponse(t, sdk, "compute_networks_subnets_list", rows(subnet(appSubnet, appCIDR), subnet(restoreSubnet, restoreCIDR)), 0)
	accounts, err := provision.PrerequisiteServiceAccounts(c)
	if err != nil {
		t.Fatal(err)
	}
	// The application identities the operator creates before planning.
	applications, err := provision.ApplicationServiceAccounts(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range applications {
		if !slices.Contains(accounts, account) {
			accounts = append(accounts, account)
		}
	}
	var identities []map[string]any
	for i, account := range accounts {
		identities = append(identities, map[string]any{"email": account, "projectId": c.Project(), "uniqueId": fmt.Sprintf("1%020d", i)})
	}
	scriptResponse(t, sdk, "iam_service-accounts_list", rows(identities...), 0)
	var services []map[string]any
	for _, name := range observation.ProvisioningInventoryAPIs() {
		services = append(services, map[string]any{"config": map[string]any{"name": name}, "state": "ENABLED"})
	}
	scriptResponse(t, sdk, "services_list", rows(services...), 0)
	for _, key := range []string{"compute_firewall-rules_list", "compute_routers_list", "compute_addresses_list", "compute_instances_list", "compute_disks_list", "compute_snapshots_list", "compute_resource-policies_list", "storage_buckets_list", "secrets_list", "iam_roles_list"} {
		scriptResponse(t, sdk, key, "[]", 0)
	}
	scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
	scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", `{"fingerprint":"YWJjZA==","zone":"`+zone+`"}`, 0)
}

func sortRestoreObjects(objects []RestoreObject) {
	for i := 1; i < len(objects); i++ {
		for j := i; j > 0 && objects[j-1].Name > objects[j].Name; j-- {
			objects[j-1], objects[j] = objects[j], objects[j-1]
		}
	}
}

// runRestoreReviewSDK builds a restore rehearsal review of a completed
// deployment through the production Go-client boundary and checks that it
// chose the newest completed backup, bound the copy, derived the isolated
// target, priced it, stayed read-only and fails closed with a named step.
func runRestoreReviewSDK(t *testing.T, fault string) {
	t.Helper()
	f := restoreReviewFixture(t)
	if fault == "foreign-metadata" {
		// The newest completed backup's metadata names another backup (same
		// size, so only its contents differ).
		var meta map[string]any
		if json.Unmarshal(f.provider.content[f.chosen.Name], &meta) != nil {
			t.Fatal("metadata fixture")
		}
		meta["name"] = "ctrldb-" + strings.Repeat("f", 24)
		tampered, _ := json.Marshal(meta)
		if len(tampered) != len(f.provider.content[f.chosen.Name]) {
			t.Fatal("tampered metadata changed size")
		}
		f.provider.content[f.chosen.Name] = tampered
	}
	started := time.Now()
	encoded, summary, err := f.client.ReviewRestoreRehearsal(context.Background(), RestoreReviewOptions{Directory: f.directory, ApplyOperationID: f.approval.Scope().OperationID, OperationID: f.operation})
	elapsed := time.Since(started)
	t.Logf("restore review took %s (listings %d, metadata reads %d, downloads %d, catalog pages %d)", elapsed.Round(time.Millisecond), f.provider.listings, f.provider.reads, f.provider.media, f.provider.pricing)
	if len(f.provider.mutations) != 0 {
		t.Fatal("restore review sent a mutation", f.provider.mutations)
	}
	if fault == "foreign-metadata" {
		if err == nil || len(encoded) != 0 || !strings.Contains(err.Error(), "restore backup step 2") {
			t.Fatal("foreign backup metadata accepted or refusal unnamed", err)
		}
		return
	}
	if err != nil {
		t.Fatal("restore review", err)
	}
	review, err := provision.ParseRestoreReview(encoded)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil || digest != summary.ReviewSHA256 {
		t.Fatal("summary digest", err)
	}
	if review.Backup.Name != strings.TrimSuffix(filepath.Base(f.chosen.Name), ".pbm.json") || review.Backup.MetadataObject != f.chosen.Name || review.Backup.MetadataGeneration != f.chosen.Generation || review.Backup.LastWriteSeconds != f.lastWrite {
		t.Fatal("review did not choose the newest completed backup", review.Backup)
	}
	if review.CopyObjects != int64(len(f.provider.objects)) || review.CopyBytes != f.copyBytes || review.MaxCopyBytes != 2*f.copyBytes+(256<<20) {
		t.Fatal("copy bounds", review.CopyObjects, review.CopyBytes, review.MaxCopyBytes)
	}
	if review.Source.Bucket != f.provider.bucket || review.Source.BucketGeneration != "1790000000000001" || review.OperationID != f.operation || review.ApplyOperationID != f.approval.Scope().OperationID || !review.DisableTargetDeletionProtection {
		t.Fatal("review lost the source or operation binding", review.Source)
	}
	if summary.Instance != f.target.Instance || summary.Bucket != f.target.Bucket || summary.Subtotal <= 0 || review.SubtotalMicros != summary.Subtotal || review.ValidUntil.Sub(review.CreatedAt) < restoreMinimumValidity {
		t.Fatal("review target, cost or validity", summary)
	}
	if _, _, err := review.Target(); err != nil {
		t.Fatal("review target plan", err)
	}
	// The newest metadata (a failed backup) is read and skipped, then the
	// chosen one: two exact-generation reads with their downloads.
	if f.provider.listings != 1 || f.provider.reads != 2 || f.provider.media != 2 || f.provider.pricing != 1 {
		t.Fatal("unexpected provider reads", f.provider.listings, f.provider.reads, f.provider.media, f.provider.pricing)
	}
}

func TestRestoreReviewThroughSDK(t *testing.T) {
	for _, fault := range []string{"none", "foreign-metadata"} {
		t.Run(fault, func(t *testing.T) { runRestoreReviewSDK(t, fault) })
	}
}
