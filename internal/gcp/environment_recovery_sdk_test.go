// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// testRecoverySource makes the composite deployment's plan recover a lost
// environment; nil for every other test.
var testRecoverySource func(config.ProvisioningConfiguration, string, time.Time) json.RawMessage

// testRecoveryRestoreTime is how long the fixture host reports nothing but
// ownership after the restore command, as a real restore does.
var testRecoveryRestoreTime time.Duration

// testRecoveryProgress is told the host command that comes next.
var testRecoveryProgress func(string)

// recoveryStorageProvider is a lost environment's second-region bucket and the
// new home bucket's objects, in front of the composite provider. The lost
// bucket only answers reads.
type recoveryStorageProvider struct {
	next           http.RoundTripper
	lost, home     string
	prefix         string
	objects        []RestoreObject
	content        map[string][]byte
	mu             sync.Mutex
	copied         []RestoreObject
	lostWrites     []string
	corruptCopy    bool
	homeListings   int
	tagReads       int
	objectsAtStart []RestoreObject
	// notWriter withholds storage.objects.create from the operator, as a
	// project owner without a storage role; writerChecks counts the question.
	notWriter    bool
	writerChecks int
}

func (p *recoveryStorageProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	// The composite provider takes its own time for what it answers, so only
	// this provider's answers wait here, and neither waits under the mutex.
	response, err := p.answer(r)
	if response == nil && err == nil {
		return p.next.RoundTrip(r)
	}
	time.Sleep(providerLatency())
	return response, err
}

// denyAnswer plays the lost environment's two deny policies, which stay on the
// project after its server is gone: for a new bucket the Troubleshooter cannot
// evaluate their tag conditions (see testdata/unrelated-deny-policies.json),
// and the bucket's effective tags are only its own.
func (p *recoveryStorageProvider) denyAnswer(r *http.Request) (*http.Response, error) {
	respond := func(body any) (*http.Response, error) {
		response := compositeJSON(200, body)
		response.Request = r
		return response, nil
	}
	if strings.HasSuffix(r.URL.Host, "-cloudresourcemanager.googleapis.com") && r.URL.Path == "/v3/effectiveTags" {
		p.mu.Lock()
		p.tagReads++
		p.mu.Unlock()
		return respond(map[string]any{})
	}
	if r.URL.Host != "policytroubleshooter.googleapis.com" || r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var input struct {
		Tuple map[string]any `json:"accessTuple"`
	}
	if err != nil || json.Unmarshal(raw, &input) != nil {
		return nil, err
	}
	if input.Tuple["permission"] == recoveryCopyPermission && input.Tuple["conditionContext"] != nil && strings.HasPrefix(fmt.Sprint(input.Tuple["fullResourceName"]), "//cloudresourcemanager.googleapis.com/projects/") {
		p.mu.Lock()
		p.writerChecks++
		p.mu.Unlock()
		overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
		if p.notWriter {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		return respond(map[string]any{"accessTuple": input.Tuple, "overallAccessState": overall, "allowPolicyExplanation": map[string]any{"allowAccessState": allow}, "denyPolicyExplanation": map[string]any{"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"}, "pabPolicyExplanation": map[string]any{"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"}})
	}
	if input.Tuple["permission"] != "storage.buckets.setIamPolicy" {
		return nil, nil
	}
	recorded, err := os.ReadFile("testdata/unrelated-deny-policies.json")
	var answer map[string]any
	if err != nil || json.Unmarshal(recorded, &answer) != nil {
		return nil, errors.New("recorded deny policies")
	}
	answer["accessTuple"] = input.Tuple
	if r.URL.Query().Get("fields") != googleBackupDenyAccessProjection {
		answer["denyPolicyExplanation"] = map[string]any{"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO"}
	}
	return respond(answer)
}

// answer returns nil for a request that the composite provider answers.
func (p *recoveryStorageProvider) answer(r *http.Request) (*http.Response, error) {
	if response, err := p.denyAnswer(r); response != nil || err != nil {
		return response, err
	}
	lost, home := "/storage/v1/b/"+p.lost+"/o", "/storage/v1/b/"+p.home+"/o"
	respond := func(status int, body any) (*http.Response, error) {
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil
	}
	item := func(o RestoreObject) map[string]any {
		return map[string]any{"kind": "storage#object", "bucket": o.Bucket, "name": o.Name, "size": o.Size, "crc32c": o.CRC32C, "generation": o.Generation, "metageneration": "1", "storageClass": "STANDARD", "timeCreated": o.TimeCreated.Format(time.RFC3339Nano), "updated": o.TimeCreated.Format(time.RFC3339Nano)}
	}
	list := func(objects []RestoreObject) (*http.Response, error) {
		items := []any{}
		for _, o := range objects {
			items = append(items, item(o))
		}
		return respond(200, map[string]any{"kind": "storage#objects", "items": items})
	}
	if r.URL.Host != "storage.googleapis.com" {
		return nil, nil
	}
	q := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == lost:
		return list(p.objects)
	case r.Method == http.MethodGet && r.URL.Path == home && q.Get("prefix") == p.prefix && p.homeListings < 2:
		// The copy stage lists the new bucket before and after it copies. Later
		// readers see the composite's own objects, which the host peer writes.
		p.homeListings++
		return list(append(slices.Clone(p.objectsAtStart), p.copied...))
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, lost+"/"):
		for _, o := range p.objects {
			if o.Name != strings.TrimPrefix(r.URL.Path, lost+"/") || q.Get("generation") != o.Generation {
				continue
			}
			if q.Get("alt") == "media" {
				data := p.content[o.Name]
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/octet-stream"}, "X-Goog-Generation": []string{o.Generation}}, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
			}
			return respond(200, item(o))
		}
		return respond(404, compositeGoogleError(404, "no such object generation"))
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, lost+"/") && strings.Contains(r.URL.Path, "/rewriteTo/b/"+p.home+"/o/"):
		if p.notWriter {
			return respond(403, compositeGoogleError(403, "storage.objects.create is not granted"))
		}
		source, destination, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, lost+"/"), "/rewriteTo/b/"+p.home+"/o/")
		if source != destination || q.Get("ifGenerationMatch") != "0" || slices.ContainsFunc(p.copied, func(o RestoreObject) bool { return o.Name == destination }) {
			return respond(412, compositeGoogleError(412, "copy precondition"))
		}
		for _, o := range p.objects {
			if o.Name != source || o.Generation != q.Get("sourceGeneration") {
				continue
			}
			c := o
			c.Bucket, c.Generation, c.TimeCreated = p.home, fmt.Sprint(1800000000200000+len(p.copied)), time.Now().UTC().Truncate(time.Millisecond)
			if p.corruptCopy {
				c.CRC32C = "AAAAAA=="
			}
			p.copied = append(p.copied, c)
			sortRestoreObjects(p.copied)
			return respond(200, map[string]any{"kind": "storage#rewriteResponse", "done": true, "totalBytesRewritten": o.Size, "objectSize": o.Size, "resource": item(c)})
		}
		return respond(404, compositeGoogleError(404, "no such source generation"))
	case r.Method != http.MethodGet && strings.Contains(r.URL.Path, "/b/"+p.lost):
		p.lostWrites = append(p.lostWrites, r.Method+" "+r.URL.Path)
		return respond(403, compositeGoogleError(403, "the lost environment is read-only"))
	}
	return nil, nil
}

// lostEnvironmentStorage writes one backup and two following oplog chunks as
// PBM leaves them in a second-region bucket, and the matching review.
func lostEnvironmentStorage(t *testing.T, cfg config.ProvisioningConfiguration, account string, at time.Time) (*recoveryStorageProvider, json.RawMessage) {
	t.Helper()
	var manifest struct {
		Spec struct {
			MongoDB struct {
				MajorLine  string `json:"majorLine"`
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
			PBM struct {
				Bucket  string `json:"bucket"`
				Version string `json:"version"`
				Prefix  string `json:"prefix"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(cfg.Manifest().JSON(), &manifest) != nil {
		t.Fatal("manifest")
	}
	m := manifest.Spec
	p := &recoveryStorageProvider{lost: "lost-environment-dr", home: m.PBM.Bucket, prefix: m.PBM.Prefix + "/", content: map[string][]byte{}}
	add := func(name string, data []byte, created time.Time) {
		o := RestoreObject{Bucket: p.lost, Name: p.prefix + name, Size: fmt.Sprint(len(data)), CRC32C: restoreReviewCRC(data), Generation: fmt.Sprint(1790000000001000 + len(p.objects)), TimeCreated: created}
		p.objects, p.content[o.Name] = append(p.objects, o), data
	}
	last := at.Add(-time.Hour).Truncate(time.Second)
	oid := bson.NewObjectIDFromTimestamp(last.Add(-time.Minute))
	_, raw := recoveryMetadataFixture(t, oid.Hex(), last, func(b *retentionPBMMetadata) {
		b.Replsets[0].Name, b.Replsets[0].MongoVersion, b.Replsets[0].PBMVersion = m.MongoDB.ReplicaSet, m.MongoDB.MajorLine+".32", m.PBM.Version
	})
	name := "ctrldb-" + oid.Hex()
	add(name+".pbm.json", raw, last.Add(time.Minute))
	files := recoveryBackupFixture(m.MongoDB.ReplicaSet, provision.RecoveryWrites{FirstSeconds: uint32(last.Unix()) - 10, FirstIncrement: 1, LastSeconds: uint32(last.Unix()), LastIncrement: 2})
	for _, file := range slices.Sorted(maps.Keys(files)) {
		add(name+"/"+file, files[file], last.Add(time.Minute))
	}
	from := last
	for i := range 2 {
		to := from.Add(15 * time.Minute)
		start := 1
		if i == 0 {
			start = 2
		}
		add(fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-1.oplog.s2", m.MongoDB.ReplicaSet, from.Format("20060102"), from.Format("20060102150405"), start, to.Format("20060102150405")), bytes.Repeat([]byte("o"), 512), to)
		from = to
	}
	sortRestoreObjects(p.objects)
	backup, writes, member, err := chooseRecoveryBackup(p.objects, m.PBM.Prefix, m.MongoDB.ReplicaSet, "", func(o RestoreObject) ([]byte, error) { return p.content[o.Name], nil })
	if err != nil {
		t.Fatal(err)
	}
	var objects []provision.RecoveryObject
	for _, o := range p.objects {
		objects = append(objects, provision.RecoveryObject{Name: o.Name, Generation: o.Generation, Size: o.Size, CRC32C: o.CRC32C})
	}
	selected, oplog, err := provision.SelectRecoveryObjects(objects, m.PBM.Prefix, m.MongoDB.ReplicaSet, backup.Name, writes, 0)
	if err != nil || len(selected) != len(objects) || oplog != uint32(from.Unix()) {
		t.Fatal(len(selected), oplog, err)
	}
	digest, total, err := provision.RecoveryObjectsDigest(selected)
	if err != nil {
		t.Fatal(err)
	}
	source, err := json.Marshal(provision.RecoverySource{Schema: "DeploymentRecoverySourceV1", Account: account, Project: cfg.Project(), ProjectNumber: "123456789", Bucket: p.lost, Prefix: m.PBM.Prefix, ReplicaSet: m.MongoDB.ReplicaSet, Member: member.Node, MongoVersion: member.MongoVersion, PBMVersion: member.PBMVersion,
		Backup: backup, FirstWriteSeconds: writes.FirstSeconds, OplogSeconds: oplog, CopyObjects: int64(len(selected)), CopyBytes: total, ObjectsSHA256: digest, CreatedAt: at.UTC().Truncate(time.Second), ValidUntil: at.UTC().Truncate(time.Second).Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return p, source
}

// recoverySourceOnce keeps one lost environment for a whole test: the fixture
// compiles its plan more than once, and every compilation must recover the
// same backup.
func recoverySourceOnce(t *testing.T, provider **recoveryStorageProvider) func(config.ProvisioningConfiguration, string, time.Time) json.RawMessage {
	var once sync.Once
	var source json.RawMessage
	return func(cfg config.ProvisioningConfiguration, account string, at time.Time) json.RawMessage {
		once.Do(func() { *provider, source = lostEnvironmentStorage(t, cfg, account, at) })
		return source
	}
}

// testRecoveryReceipt is what a recovering host reports for each command.
func testRecoveryReceipt(frame hostoperation.ControllerFrame, public ed25519.PublicKey, claim string, storage hostoperation.PBMStorageReceipt) ([]byte, error) {
	verified, err := hostoperation.VerifyRestoreRehearsalPermit(public, frame.Document, frame.Signature, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	permit := verified.Permit()
	if permit.Kind != frame.Kind || permit.Request.ClaimSHA256 != claim {
		return nil, errors.New("recovery permit binding")
	}
	if frame.Kind == "recover-accounts" {
		started := time.Now().UTC()
		o := storage.Observed
		o.DocumentSHA256, o.ObservedAt = strings.Repeat("e", 64), started
		o.Epoch.Seconds++
		storage.Observed, storage.Intent.Epoch, storage.Intent.DocumentSHA256 = o, o.Epoch, o.DocumentSHA256
		return json.Marshal(hostoperation.RecoveryAccountsReceipt{Schema: "HostRecoveryAccountsV1", ClaimSHA256: claim, Accounts: hostmongo.RecoveredAccounts{RemovedUsers: 2, RootVerified: true, ObservedAt: started}, Storage: storage, StartedAt: started, CompletedAt: started, Verified: true})
	}
	// The composite's backup ended an hour before the fixture's clock; the
	// restore peer's canaries follow the permit's own recovery second.
	receipt := restorePeerReceipt(permit, claim, permit.OplogSeconds-1800)
	receipt.Window.End.Seconds = permit.OplogSeconds
	if frame.Kind == "recover-catalog" {
		base := permit
		base.Kind, base.OplogSeconds = "restore-base", 0
		receipt = restorePeerReceipt(base, claim, permit.OplogSeconds-1800)
		receipt.Kind, receipt.Restore, receipt.Progress, receipt.Canaries = frame.Kind, hostmongo.RestoreDispatchReceipt{}, hostmongo.RestoreProgress{}, hostmongo.CanaryObservation{}
		receipt.Window.End.Seconds = permit.OplogSeconds
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	return raw, verified.ValidateRestoreReceipt(raw, true)
}

func TestApplyRecoversALostEnvironmentThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	// Three more host commands than an ordinary deployment: under the race
	// detector they outlast the fixture host's four-minute connection.
	savedSession := hostSessionFixtureLimit
	hostSessionFixtureLimit = 20 * time.Minute
	t.Cleanup(func() { hostSessionFixtureLimit = savedSession })
	var provider *recoveryStorageProvider
	testRecoverySource = recoverySourceOnce(t, &provider)
	t.Cleanup(func() { testRecoverySource = nil })
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		provider.next = f.Client.googleIdentity.base
		f.Client.googleIdentity.base = provider
		result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		if err != nil || result.Completion == nil {
			t.Fatal("recovery apply", err)
		}
		if at := slices.Index(reached, "recovery copy"); at < 1 || reached[at-1] != "protected backup storage" || !slices.Contains(result.Completed, "recovery copy") {
			t.Fatal("recovery copy stage", reached)
		}
		if provider.writerChecks == 0 {
			t.Fatal("the copy permission was not checked first")
		}
		// Both new buckets got their IAM policy beside the lost ones' rules.
		if provider.tagReads < 2 {
			t.Fatal("the lost environment's deny policies were not met", provider.tagReads)
		}
		if len(provider.copied) != len(provider.objects) || len(provider.lostWrites) != 0 {
			t.Fatal("copies and the lost environment", len(provider.copied), provider.lostWrites)
		}
		raw, err := os.ReadFile(f.Options.Directory.Path() + "/deployment-recovery-copy-" + result.Completion.OperationID + ".verified.json")
		if err != nil || !bytes.Contains(raw, []byte("DeploymentRecoveryCopyVerifiedV1")) {
			t.Fatal("copy record", err)
		}
		for _, kind := range hostoperation.RecoveryKinds()[2:5] {
			if _, err := os.Stat(f.Options.Directory.Path() + "/host-admission-" + result.Completion.OperationID + ".protection." + kind + ".verified.json"); err != nil {
				t.Fatal("recovery command record", kind, err)
			}
		}
	})
}

// A project owner cannot write to the new home bucket. Apply must say so before
// it creates anything, not when the copy fails an hour later.
func TestApplyRecoveryNeedsObjectCreationFirstThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	var provider *recoveryStorageProvider
	testRecoverySource = recoverySourceOnce(t, &provider)
	t.Cleanup(func() { testRecoverySource = nil })
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		provider.notWriter = true
		provider.next = f.Client.googleIdentity.base
		f.Client.googleIdentity.base = provider
		var reached []string
		f.Options.Progress = func(stage string) { reached = append(reached, stage) }
		result, err := f.Client.ApplyApprovedDeployment(context.Background(), f.Options)
		if !errors.Is(err, errRecoveryCopyAccess) || !errors.Is(err, errDeploymentApply) || len(reached) != 0 || len(result.Completed) != 0 || provider.writerChecks == 0 || len(provider.copied) != 0 || len(provider.lostWrites) != 0 {
			t.Fatal(err, reached, result.Completed, provider.writerChecks, provider.lostWrites)
		}
	})
}

func TestApplyRecoveryStopsOnChangedOrCorruptStorageThroughSDK(t *testing.T) {
	for name, change := range map[string]func(*recoveryStorageProvider){
		"the reviewed backup was replaced": func(p *recoveryStorageProvider) { p.objects[0].Generation += "1" },
		"a copy has another checksum":      func(p *recoveryStorageProvider) { p.corruptCopy = true },
		"the new bucket is not empty": func(p *recoveryStorageProvider) {
			p.objectsAtStart = []RestoreObject{{Bucket: p.home, Name: p.prefix + "foreign", Size: "1", CRC32C: "AAAAAA==", Generation: "5", TimeCreated: time.Now().UTC().Truncate(time.Second)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
			var provider *recoveryStorageProvider
			testRecoverySource = recoverySourceOnce(t, &provider)
			t.Cleanup(func() { testRecoverySource = nil })
			runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
				change(provider)
				provider.next = f.Client.googleIdentity.base
				f.Client.googleIdentity.base = provider
				result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
				if err == nil || result.Completion != nil || !errors.Is(err, errRecoveryCopy) || reached[len(reached)-1] != "recovery copy" || len(provider.lostWrites) != 0 {
					t.Fatal(err, reached, provider.lostWrites)
				}
			})
		})
	}
}
