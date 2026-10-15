// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

const restoreReviewOperation = "op-1a2b3c4d5e6f7a8b"

// restoreReviewFixture compiles a source deployment plan and the derived
// target plan beside it, and returns a canonical review of them.
func restoreReviewFixture(t *testing.T) RestoreReview {
	t.Helper()
	request, seed := requestFixture(t)
	source, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	target, err := DeriveRestoreTarget(request.Configuration, restoreReviewOperation)
	if err != nil {
		t.Fatal(err)
	}
	c := target.Configuration
	provider := func(path string) string { return "projects/" + c.Project() + "/" + path }
	s := seed
	s.Resources = append(append([]observation.Resource(nil), s.Resources...),
		observation.Resource{Kind: observation.ResourceNetwork, Name: c.Network(), Project: c.Project(), Location: "global", ProviderID: provider("global/networks/" + c.Network())},
		observation.Resource{Kind: observation.ResourceSubnetwork, Name: c.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + c.Subnet())},
		observation.Resource{Kind: observation.ResourceSubnetwork, Name: request.Configuration.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + request.Configuration.Subnet())},
	)
	inventory, err := observation.NewProvisioningInventory(s, c.Revision())
	if err != nil {
		t.Fatal(err)
	}
	r := request
	r.Configuration, r.Inventory = c, inventory
	plan, err := CompileRestoreTarget(r)
	if err != nil {
		t.Fatal(err)
	}
	created := request.Now.Add(time.Second)
	expires, err := plan.Review(created)
	if err != nil {
		t.Fatal(err)
	}
	until := created.Add(RestoreReviewValidity)
	if expires.ExpiresAt.Before(until) {
		until = expires.ExpiresAt
	}
	name := "ctrldb-0123456789abcdef01234567"
	return RestoreReview{
		Schema: "RestoreReviewV1", Class: string(request.Configuration.Manifest().Identity().Metadata.Class), Account: request.Account, Project: c.Project(), ProjectNumber: "123456789012", Environment: c.Environment(),
		ApplyOperationID: "op-0000000000000001", OperationID: restoreReviewOperation, ApplyApprovalSHA256: strings.Repeat("a", 64), ApplyApprovedAt: request.Now, ApplyPlan: source.JSON(),
		Source:      RestoreSource{Instance: request.Configuration.Instance(), Member: request.Configuration.Instance() + ".us-central1-a.c.example.internal:27017", Bucket: "example-home", BucketGeneration: "1700000000000001", Prefix: target.Prefix},
		Backup:      RestoreBackup{Name: name, MetadataObject: target.Prefix + "/" + name + ".pbm.json", MetadataGeneration: "1700000000000002", LastWriteSeconds: 1, MetadataCreated: request.Now},
		CopyObjects: 3, CopyBytes: 1000, MaxCopyBytes: 2000, DisableTargetDeletionProtection: true, TargetPlan: plan.JSON(), Cost: json.RawMessage(`{"schema":"synthetic"}`), SubtotalMicros: 1,
		CreatedAt: created, ValidUntil: until,
	}
}

func encodeRestoreReview(t *testing.T, r RestoreReview) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRestoreReviewAcceptsOnlyTheDerivedTargetOfTheReviewedDeployment(t *testing.T) {
	r := restoreReviewFixture(t)
	parsed, err := ParseRestoreReview(encodeRestoreReview(t, r))
	if err != nil {
		t.Fatal(err)
	}
	target, plan, err := parsed.Target()
	if err != nil || !strings.Contains(string(plan.JSON()), target.Instance) || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) {
		t.Fatal("parsed review target", err)
	}
	for name, edit := range map[string]func(*RestoreReview){
		"no protection cleanup consent": func(v *RestoreReview) { v.DisableTargetDeletionProtection = false },
		"outlives target plan":          func(v *RestoreReview) { v.ValidUntil = v.CreatedAt.Add(RestoreReviewValidity + time.Minute) },
		"other operation":               func(v *RestoreReview) { v.OperationID = "op-ffffffffffffffff" },
		"same operation":                func(v *RestoreReview) { v.OperationID = v.ApplyOperationID },
		"foreign source member":         func(v *RestoreReview) { v.Source.Member = "other-db.example.internal:27017" },
		"other prefix":                  func(v *RestoreReview) { v.Source.Prefix = "r9" },
		"foreign backup object":         func(v *RestoreReview) { v.Backup.MetadataObject = "r9/" + v.Backup.Name + ".pbm.json" },
		"future backup":                 func(v *RestoreReview) { v.Backup.MetadataCreated = v.CreatedAt.Add(time.Second) },
		"unbounded copy":                func(v *RestoreReview) { v.MaxCopyBytes = 2*v.CopyBytes + (1 << 30) + 1 },
		"no cost":                       func(v *RestoreReview) { v.SubtotalMicros = 0 },
		"swapped plans":                 func(v *RestoreReview) { v.TargetPlan, v.ApplyPlan = v.ApplyPlan, v.TargetPlan },
		"approved after review":         func(v *RestoreReview) { v.ApplyApprovedAt = v.CreatedAt },
	} {
		v := restoreReviewFixture(t)
		edit(&v)
		if _, err := ParseRestoreReview(encodeRestoreReview(t, v)); err == nil {
			t.Fatal("unsafe restore review accepted", name)
		}
	}
	raw := encodeRestoreReview(t, r)
	if _, err := ParseRestoreReview(append([]byte(" "), raw...)); err == nil {
		t.Fatal("non-canonical review accepted")
	}
}

// TestWriteRestoreReviewFixture regenerates the control package's canonical
// restore review fixture when CTRLDB_WRITE_FIXTURES=1; otherwise it checks
// the committed fixture still parses unchanged.
func TestWriteRestoreReviewFixture(t *testing.T) {
	raw := encodeRestoreReview(t, restoreReviewFixture(t))
	path := "../control/testdata/restore-review.json"
	if os.Getenv("CTRLDB_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(committed, raw) {
		t.Fatal("control restore review fixture is stale; regenerate with CTRLDB_WRITE_FIXTURES=1", err)
	}
}
