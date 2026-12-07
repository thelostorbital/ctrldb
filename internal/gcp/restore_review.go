// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"go.mongodb.org/mongo-driver/v2/bson"
)

var errRestoreReview = errors.New("restore rehearsal review incomplete; it is built only from a completed deployment's own records and fresh provider reads")

var restoreMetadataName = regexp.MustCompile(`/(ctrldb-([0-9a-f]{24}))\.pbm\.json$`)

// RestoreReviewOptions name the completed deployment and the new operation.
type RestoreReviewOptions struct {
	Directory        control.StateDirectory
	ApplyOperationID string
	OperationID      string
}

// RestoreReviewSummary is the operator view of a review; execution re-reads
// everything.
type RestoreReviewSummary struct {
	Backup       provision.RestoreBackup `json:"backup"`
	CopyObjects  int64                   `json:"copyObjects"`
	CopyBytes    int64                   `json:"copyBytes"`
	Instance     string                  `json:"instance"`
	Bucket       string                  `json:"bucket"`
	Subtotal     int64                   `json:"subtotalMicros"`
	ValidUntil   time.Time               `json:"validUntil"`
	ReviewSHA256 string                  `json:"reviewSha256"`
}

// restoreSourceRecords are the completed apply's own verified facts.
type restoreSourceRecords struct {
	approval control.DeploymentApproval
	source   provision.RestoreSource
	class    string
	number   string
}

func readRestoreSource(directory control.StateDirectory, operation string) (restoreSourceRecords, error) {
	// Refusals are numbered in source order ("restore source step N").
	fail := func(step int, err error) (restoreSourceRecords, error) {
		return restoreSourceRecords{}, restoreReviewStep("restore source", step, err)
	}
	raw, err := directory.ReadRecord("deployment-approval-"+operation+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail(1, err)
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil || approval.WorkflowID() != domain.ProvisioningWorkflowID || approval.Scope().OperationID != operation {
		return fail(2, err)
	}
	read := func(name string, out any) bool {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		return err == nil && json.Unmarshal(raw, out) == nil
	}
	gate := "deployment-storage-admission-" + operation
	var terminal struct{ Schema string }
	if !read(gate+".deployment-terminal-result.json", &terminal) || terminal.Schema != "DeploymentCompletionV1" {
		return fail(3, err)
	}
	var guest hosttransport.GuestIdentity
	if !read("deployment-host-enrollment-"+operation+".guest.json", &guest) || guest.Hostname == "" || guest.Instance == "" {
		return fail(4, err)
	}
	var verified struct {
		Schema string
		Proof  json.RawMessage
	}
	var bucket struct {
		Result struct{ Bucket control.BucketDescriptor }
	}
	if !read("deployment-backup-"+operation+"-backup.verified.json", &verified) || !strings.HasSuffix(verified.Schema, "VerifiedV1") || json.Unmarshal(verified.Proof, &bucket) != nil || bucket.Result.Bucket.Generation <= 0 {
		return fail(5, err)
	}
	var plan struct {
		Manifest struct {
			Metadata struct {
				Class string `json:"class"`
			} `json:"metadata"`
			Spec struct {
				PBM struct {
					Bucket string `json:"bucket"`
					Prefix string `json:"prefix"`
				} `json:"pbm"`
			} `json:"spec"`
		} `json:"manifest"`
	}
	number, err := approval.ReviewedProjectNumber()
	if err != nil || json.Unmarshal(approval.PlanJSON(), &plan) != nil || plan.Manifest.Spec.PBM.Bucket != bucket.Result.Bucket.Identity.Name {
		return fail(6, err)
	}
	return restoreSourceRecords{
		approval: approval, class: plan.Manifest.Metadata.Class, number: number,
		source: provision.RestoreSource{Instance: guest.Instance, Member: guest.Hostname + ":27017", Bucket: bucket.Result.Bucket.Identity.Name, BucketGeneration: strconv.FormatInt(bucket.Result.Bucket.Generation, 10), Prefix: plan.Manifest.Spec.PBM.Prefix},
	}, nil
}

// chooseRestoreBackup returns the newest completed CtrlDB logical backup in
// the listing, reading at most eight metadata objects, newest first.
func chooseRestoreBackup(objects []RestoreObject, prefix string, read func(RestoreObject) ([]byte, error)) (provision.RestoreBackup, error) {
	type candidate struct {
		object RestoreObject
		name   string
		oid    bson.ObjectID
	}
	var candidates []candidate
	for _, o := range objects {
		match := restoreMetadataName.FindStringSubmatch(o.Name)
		if match == nil || o.Name != prefix+"/"+match[1]+".pbm.json" {
			continue
		}
		oid, err := bson.ObjectIDFromHex(match[2])
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{o, match[1], oid})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].oid.Timestamp().After(candidates[j].oid.Timestamp()) })
	for i, c := range candidates {
		if i == 8 {
			break
		}
		raw, err := read(c.object)
		if err != nil {
			return provision.RestoreBackup{}, restoreReviewStep("restore backup", 1, err)
		}
		var meta struct {
			Name      string `json:"name"`
			OPID      string `json:"opid"`
			Type      string `json:"type"`
			Status    string `json:"status"`
			LastWrite struct {
				T uint32 `json:"T"`
				I uint32 `json:"I"`
			} `json:"last_write_ts"`
		}
		if json.Unmarshal(raw, &meta) != nil || meta.Name != c.name || meta.OPID != c.oid.Hex() {
			return provision.RestoreBackup{}, restoreReviewStep("restore backup", 2, nil)
		}
		if meta.Status != "done" || meta.Type != "logical" || meta.LastWrite.T == 0 {
			continue
		}
		return provision.RestoreBackup{Name: c.name, MetadataObject: c.object.Name, MetadataGeneration: c.object.Generation, LastWriteSeconds: meta.LastWrite.T, MetadataCreated: c.object.TimeCreated.UTC()}, nil
	}
	return provision.RestoreBackup{}, restoreReviewStep("restore backup", 3, nil)
}

// restoreReviewStep names a review refusal ("<name> step N") that still
// matches errRestoreReview. A named cause, a deadline, a cancellation or a
// failed read's fixed kind and source nest in the name; provider text never
// does.
func restoreReviewStep(name string, step int, cause error) error {
	named, _ := stagedStep(name, step, cause).(stagedError)
	return refusalError{errRestoreReview, named.stage}
}

// planRejection names a plan's own fixed rejection reason in a refusal, for
// example "selected machine type is unavailable or deprecated".
func planRejection(err error) error {
	reason, ok := strings.CutPrefix(err.Error(), provision.ErrPlanRejected.Error()+": ")
	if !ok || !errors.Is(err, provision.ErrPlanRejected) {
		return err
	}
	return stagedError{err, reason}
}

// ReviewRestoreRehearsal builds the canonical review of one isolated restore
// rehearsal. It mutates nothing and authorizes nothing.
func (c *ReadClient) ReviewRestoreRehearsal(ctx context.Context, o RestoreReviewOptions) ([]byte, RestoreReviewSummary, error) {
	// Refusals are numbered in source order ("restore review step N"); a
	// refusal caused by a named one carries both names.
	fail := func(step int, err error) ([]byte, RestoreReviewSummary, error) {
		return nil, RestoreReviewSummary{}, restoreReviewStep("restore review", step, err)
	}
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return fail(1, nil)
	}
	records, err := readRestoreSource(o.Directory, o.ApplyOperationID)
	if err != nil {
		return fail(2, err)
	}
	scope := records.approval.Scope()
	applyAt := approvedAt(records.approval)
	sourcePlan, err := provision.Parse(records.approval.PlanJSON())
	if err != nil {
		return fail(3, err)
	}
	executor, err := sourcePlan.HostExecutor(applyAt)
	if err != nil {
		return fail(4, err)
	}
	var manifest struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(records.approval.PlanJSON(), &manifest) != nil {
		return fail(5, err)
	}
	document, err := config.DecodeManifest(manifest.Manifest)
	if err != nil {
		return fail(6, err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return fail(7, err)
	}
	target, err := provision.DeriveRestoreTarget(configuration, o.OperationID)
	if err != nil {
		return fail(8, err)
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != records.number {
		return fail(9, err)
	}
	s := records.source
	objects, err := c.listRestoreObjects(ctx, scope.Account, scope.Project, s.Bucket, s.Prefix+"/")
	if err != nil {
		return fail(10, err)
	}
	var total int64
	for _, object := range objects {
		size, err := strconv.ParseInt(object.Size, 10, 64)
		if err != nil || size < 0 || total > math.MaxInt64-size {
			return fail(11, err)
		}
		total += size
	}
	backup, err := chooseRestoreBackup(objects, s.Prefix, func(object RestoreObject) ([]byte, error) {
		return c.readRestoreObject(ctx, scope.Account, scope.Project, s.Bucket, s.Prefix+"/", object)
	})
	if err != nil || total <= 0 {
		return fail(12, err)
	}
	imageRequest, err := provision.BootImageRequest(target.Configuration, scope.Account)
	if err != nil {
		return fail(13, err)
	}
	inventory, err := c.ObserveProvisioning(ctx, ProvisioningReadRequest{Account: scope.Account, Configuration: target.Configuration})
	if err != nil {
		return fail(14, err)
	}
	image, err := c.ObservePublicBootSource(ctx, imageRequest)
	if err != nil {
		return fail(15, err)
	}
	metadata, err := c.ObserveBootMetadata(ctx, scope.Account, scope.Project, target.Configuration.Zone())
	if err != nil {
		return fail(16, err)
	}
	now := c.clock().UTC()
	plan, err := provision.CompileRestoreTarget(provision.Request{HostExecutor: &executor, Configuration: target.Configuration, Inventory: inventory, Account: scope.Account, Now: now, BootImage: image.Pin().JSON(), BootMetadata: metadata.JSON(), PublicBootSource: image.JSON()})
	if err != nil {
		return fail(17, planRejection(err))
	}
	cost, subtotal, err := c.priceRestoreTarget(ctx, plan, scope.Account, target.Configuration.Project(), target.Configuration.Region())
	if err != nil {
		return fail(18, err)
	}
	at := c.clock().UTC()
	// The review cannot outlive its compiled target plan, whose validity is
	// the manifest's plan validity; the cost stays priced for the full bound.
	targetReview, err := plan.Review(at)
	if err != nil || targetReview.Validity != "current" {
		return fail(19, err)
	}
	until := at.Add(provision.RestoreReviewValidity)
	if targetReview.ExpiresAt.Before(until) {
		until = targetReview.ExpiresAt
	}
	if until.Sub(at) < restoreMinimumValidity {
		return fail(20, err)
	}
	review := provision.RestoreReview{
		Schema: "RestoreReviewV1", Class: records.class, Account: scope.Account, Project: scope.Project, ProjectNumber: records.number, Environment: scope.Environment,
		ApplyOperationID: scope.OperationID, OperationID: o.OperationID, ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: applyAt, ApplyPlan: records.approval.PlanJSON(),
		Source: s, Backup: backup, CopyObjects: int64(len(objects)), CopyBytes: total, MaxCopyBytes: 2*total + (256 << 20),
		DisableTargetDeletionProtection: true, TargetPlan: plan.JSON(), Cost: cost, SubtotalMicros: subtotal, CreatedAt: at, ValidUntil: until,
	}
	encoded, err := json.Marshal(review)
	if err != nil {
		return fail(21, err)
	}
	parsed, err := provision.ParseRestoreReview(encoded)
	if err != nil {
		return nil, RestoreReviewSummary{}, err
	}
	digest, err := parsed.SHA256()
	if err != nil {
		return fail(22, err)
	}
	return encoded, RestoreReviewSummary{Backup: backup, CopyObjects: review.CopyObjects, CopyBytes: total, Instance: target.Instance, Bucket: target.Bucket, Subtotal: subtotal, ValidUntil: review.ValidUntil, ReviewSHA256: digest}, nil
}

// priceRestoreTarget prices the target's machine and both disks for the whole
// review validity from a fresh Compute catalog. Copy operations and the
// temporary copy's storage are not priced (cents at rehearsal sizes); the
// review states that.
func (c *ReadClient) priceRestoreTarget(ctx context.Context, plan provision.Plan, account, project, region string) (json.RawMessage, int64, error) {
	// Refusals are numbered in source order ("restore cost step N").
	fail := func(step int, err error) (json.RawMessage, int64, error) {
		return nil, 0, restoreReviewStep("restore cost", step, err)
	}
	var wire struct {
		PricingShape *observation.MachineType `json:"pricingShape"`
	}
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.PricingShape == nil {
		return fail(1, nil)
	}
	shape := *wire.PricingShape
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: account, Project: project, Region: region, Service: pricing.ComputeCatalogService})
	if err != nil {
		return fail(2, err)
	}
	at := c.clock().UTC()
	seconds := int64(provision.RestoreReviewValidity / time.Second)
	items, err := plan.InfrastructureUsageForShape(shape, seconds, at)
	if err != nil || len(items) != 4 {
		return fail(3, err)
	}
	type component struct {
		ResourceID string          `json:"resourceId"`
		Cost       json.RawMessage `json:"cost"`
	}
	var components []component
	total := int64(0)
	for _, item := range items {
		priced, err := catalog.PriceInfrastructure(item.Usage, at)
		if err != nil {
			return fail(4, err)
		}
		micros, err := priced.Micros(at)
		if err != nil || micros < 0 || total > math.MaxInt64-micros {
			return fail(5, err)
		}
		total += micros
		components = append(components, component{item.ResourceID, priced.JSON()})
	}
	raw, err := json.Marshal(struct {
		Schema, Currency, Scope, Unpriced string
		Seconds, SubtotalMicros           int64
		Components                        []component
		ObservedAt                        time.Time
	}{"RestoreTargetCostV1", "USD", "isolated restore target machine and disks for the whole review validity", "server-side copy operations and the temporary copy's storage", seconds, total, components, at})
	if err != nil || total <= 0 {
		return fail(6, err)
	}
	return raw, total, nil
}
