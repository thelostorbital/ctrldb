// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/retention"
)

// RetentionOptions require explicit future-growth assumptions. No deletion
// credit, lifetime cap, or complete deployment-cost claim is implied.
type RetentionOptions struct {
	Directory         control.StateDirectory
	ApplyOperationID  string
	ForecastSeconds   int64
	NewBytesPerBucket int64
}
type RetentionBucketSummary struct {
	Name                    string          `json:"name"`
	Generation              string          `json:"generation"`
	Location                string          `json:"location"`
	ObjectGenerations       int             `json:"objectGenerations"`
	LiveBytes               int64           `json:"liveBytes"`
	NoncurrentBytes         int64           `json:"noncurrentBytes"`
	SoftDeletedBytes        int64           `json:"observedSoftDeletedBytes"`
	SoftDeletedComplete     bool            `json:"softDeletedComplete"`
	HeldObjectGenerations   int             `json:"heldObjectGenerations"`
	CreatedLast24HoursBytes int64           `json:"observedCreatedLast24HoursBytes"`
	OtherClassBytes         int64           `json:"otherClassBytes"`
	ForecastCost            json.RawMessage `json:"forecastCost,omitempty"`
	ForecastMicros          *int64          `json:"forecastMicros,omitempty"`
}

// DeploymentRetention is informational, scoped to the original backup pair.
// Unknown storage or recovery state remains explicit and grants no authority.
type DeploymentRetention struct {
	Schema                  string                   `json:"schema"`
	Environment             string                   `json:"environment"`
	Project                 string                   `json:"project"`
	OperationID             string                   `json:"operationId"`
	ObservedAt              time.Time                `json:"observedAt"`
	ValidUntil              time.Time                `json:"validUntil"`
	Policy                  retention.Policy         `json:"policy"`
	Preview                 retention.Preview        `json:"preview"`
	Buckets                 []RetentionBucketSummary `json:"buckets"`
	UnclassifiedLiveObjects []string                 `json:"unclassifiedLiveObjects"`
	ForecastSeconds         int64                    `json:"forecastSeconds"`
	NewBytesPerBucket       int64                    `json:"newBytesPerBucket"`
	Limitations             []string                 `json:"limitations"`
	DeletionAuthorized      bool                     `json:"deletionAuthorized"`
}

func (r DeploymentRetention) FreshAt(now time.Time) bool {
	if r.Schema != "DeploymentRetentionV1" || !monitoringEnvironment.MatchString(r.Environment) || !runProjectPattern.MatchString(r.Project) || !storageOperationIDPattern.MatchString(r.OperationID) || r.ObservedAt.IsZero() || now.Before(r.ObservedAt) || !now.Before(r.ValidUntil) || r.ValidUntil.Sub(r.ObservedAt) > observation.MaxEvidenceLifetime || r.DeletionAuthorized || !r.Preview.ObservedAt.Equal(r.ObservedAt) || len(r.Buckets) != 2 || r.Buckets[0].Name == r.Buckets[1].Name || r.ForecastSeconds <= 0 || r.ForecastSeconds > 366*86400 || r.NewBytesPerBucket < 0 || len(r.Limitations) == 0 {
		return false
	}
	snapshot := retention.Snapshot{Prefix: r.Preview.Prefix, ObservedAt: r.ObservedAt}
	for _, b := range r.Preview.Backups {
		snapshot.Backups = append(snapshot.Backups, b.Backup)
	}
	for _, c := range r.Preview.Chunks {
		snapshot.Chunks = append(snapshot.Chunks, c.Chunk)
	}
	expected, err := retention.Build(r.Policy, snapshot)
	if err != nil {
		return false
	}
	want, e1 := json.Marshal(expected)
	got, e2 := json.Marshal(r.Preview)
	if e1 != nil || e2 != nil || !bytes.Equal(want, got) {
		return false
	}
	for _, b := range r.Buckets {
		if !validRetentionSummary(b, r) {
			return false
		}
	}
	return true
}

func validRetentionSummary(b RetentionBucketSummary, r DeploymentRetention) bool {
	if !storageBucketNamePattern.MatchString(b.Name) || !validNetworkID(b.Generation) || !teardownRegionPattern.MatchString(b.Location) || b.ObjectGenerations < 0 || b.ObjectGenerations > 10000 || b.HeldObjectGenerations < 0 || b.HeldObjectGenerations > b.ObjectGenerations {
		return false
	}
	var total int64
	for _, n := range []int64{b.LiveBytes, b.NoncurrentBytes, b.SoftDeletedBytes} {
		if n < 0 || total > math.MaxInt64-n {
			return false
		}
		total += n
	}
	if b.OtherClassBytes < 0 || b.OtherClassBytes > total || b.CreatedLast24HoursBytes < 0 || b.CreatedLast24HoursBytes > total || (b.ObjectGenerations == 0 && total != 0) || (!b.SoftDeletedComplete && b.SoftDeletedBytes != 0) {
		return false
	}
	if b.OtherClassBytes > 0 {
		return b.ForecastMicros == nil && len(b.ForecastCost) == 0
	}
	if b.ForecastMicros == nil || *b.ForecastMicros < 0 || b.LiveBytes > math.MaxInt64-r.NewBytesPerBucket {
		return false
	}
	var cost struct {
		Schema, Currency string
		SubtotalMicros   int64
		Usage            pricing.RegionalStandardStorageUsage
		Excluded         []string
		CalculatedAt     time.Time
		Components       []json.RawMessage
	}
	return decodeVersionJSON(b.ForecastCost, &cost) == nil && cost.Schema == "ctrldb.ctrlboard.dev/regional-standard-storage-cost/v1" && cost.Currency == "USD" && cost.SubtotalMicros == *b.ForecastMicros && !cost.CalculatedAt.IsZero() && !cost.CalculatedAt.After(r.ObservedAt) && r.ValidUntil.Sub(cost.CalculatedAt) <= observation.MaxEvidenceLifetime && len(cost.Components) == 3 && cost.Usage == (pricing.RegionalStandardStorageUsage{Seconds: r.ForecastSeconds, LiveBytes: b.LiveBytes + r.NewBytesPerBucket, NoncurrentBytes: b.NoncurrentBytes, SoftDeletedBytes: b.SoftDeletedBytes})
}

type retentionRecords struct {
	status                  statusRecords
	targets                 [2]retentionStorageTarget
	prefix, replica, member string
	policy                  retention.Policy
}

func readRetentionRecords(dir control.StateDirectory, op string, now time.Time) (retentionRecords, error) {
	// Refusals are numbered in source order ("retention records step N").
	fail := func(step int, err error) (retentionRecords, error) {
		return retentionRecords{}, retentionStep("retention records", step, err)
	}
	s, err := readStatusRecords(dir, op, now)
	if err != nil {
		return fail(1, err)
	}
	r := retentionRecords{status: s}
	var manifest struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
			PBM struct {
				Bucket      string `json:"bucket"`
				Prefix      string `json:"prefix"`
				Replication struct {
					Bucket string `json:"drBucket"`
				} `json:"replication"`
				Retention  retention.Policy `json:"retention"`
				Historical []struct {
					Prefix string                                `json:"prefix"`
					Hold   struct{ Name, Reason, Expiry string } `json:"hold"`
				} `json:"historicalPrefixes"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(s.verify.configuration.Manifest().JSON(), &manifest) != nil {
		return fail(2, err)
	}
	p := manifest.Spec.PBM
	r.prefix, r.replica, r.policy = p.Prefix, manifest.Spec.MongoDB.ReplicaSet, p.Retention
	for _, h := range p.Historical {
		r.policy.Holds = append(r.policy.Holds, retention.Hold{Name: h.Hold.Name, Reason: h.Hold.Reason, Owner: "manifest historical-prefix hold", Expiry: h.Hold.Expiry, Scope: retention.HoldScope{Prefix: h.Prefix}})
	}
	if _, err := retention.Build(r.policy, retention.Snapshot{Prefix: r.prefix, ObservedAt: now}); err != nil {
		return fail(3, err)
	}
	scope := s.verify.approval.Scope()
	for i, step := range []string{"backup", "dr-backup"} {
		file := "deployment-" + step + "-" + op + "-" + step + ".verified.json"
		raw, err := dir.ReadRecord(file, control.MaxEnvelopeBytes)
		if err != nil {
			return fail(4, err)
		}
		var outer struct {
			Schema, RequestID string
			Proof, Ownership  json.RawMessage
		}
		var proof struct {
			Schema, RequestID    string
			Result, Dependencies json.RawMessage
			ObservedAt           time.Time
		}
		var result struct {
			Bucket   control.BucketDescriptor
			Settings json.RawMessage
		}
		if decodeVersionJSON(raw, &outer) != nil || outer.Schema != "DeploymentBackupStorageVerifiedV1" || !diskInsertRequestID.MatchString(outer.RequestID) || decodeVersionJSON(outer.Proof, &proof) != nil || proof.Schema != "DeploymentBackupStorageVerifiedV1" || proof.RequestID != outer.RequestID || proof.ObservedAt.IsZero() || proof.ObservedAt.After(s.completion.CompletedAt) || decodeVersionJSON(proof.Result, &result) != nil {
			return fail(5, err)
		}
		b := result.Bucket
		want := p.Bucket
		if i == 1 {
			want = p.Replication.Bucket
		}
		if b.Identity.Name != want || b.Identity.Project != scope.Project || b.Generation <= 0 || b.TimeCreated.IsZero() || b.TimeCreated.After(proof.ObservedAt) || !teardownRegionPattern.MatchString(b.Identity.Location) {
			return fail(6, err)
		}
		r.targets[i] = retentionStorageTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: s.verify.number, Bucket: want, Generation: strconv.FormatInt(b.Generation, 10), CreatedAt: b.TimeCreated.UTC().Format(time.RFC3339Nano)}
		r.status.files[file] = raw
	}
	guestFile := "deployment-host-enrollment-" + op + ".guest.json"
	raw, err := dir.ReadRecord(guestFile, control.MaxEnvelopeBytes)
	if err != nil {
		return fail(7, err)
	}
	var guest hosttransport.GuestIdentity
	c := s.verify.configuration
	if decodeVersionJSON(raw, &guest) != nil || guest.Schema != "HostGuestIdentityV1" || guest.Project != scope.Project || guest.Instance != c.Instance() || guest.InstanceID != s.instance.ID || guest.PrivateAddress != c.PrivateAddress() || (guest.Zone != "projects/"+scope.Project+"/zones/"+c.Zone() && guest.Zone != "projects/"+s.verify.number+"/zones/"+c.Zone()) || (guest.Hostname != c.Instance()+".c."+scope.Project+".internal" && guest.Hostname != c.Instance()+"."+c.Zone()+".c."+scope.Project+".internal") {
		return fail(8, err)
	}
	r.member = guest.Hostname + ":27017"
	r.status.files[guestFile] = raw
	if !r.status.unchanged(dir) {
		return fail(9, err)
	}
	return r, nil
}

func summarizeRetentionStorage(s retentionStorage, now time.Time) (RetentionBucketSummary, error) {
	b := RetentionBucketSummary{Name: s.Bucket, Generation: s.Generation, Location: s.BucketState.Location, ObjectGenerations: len(s.Objects), SoftDeletedComplete: s.SoftDeletedComplete}
	var total int64
	for _, o := range s.Objects {
		n, err := strconv.ParseInt(o.Size, 10, 64)
		if err != nil || n < 0 || total > math.MaxInt64-n {
			return RetentionBucketSummary{}, errRetention
		}
		total += n
		switch {
		case o.SoftDeleteTime != "":
			b.SoftDeletedBytes += n
		case o.TimeDeleted != "":
			b.NoncurrentBytes += n
		default:
			b.LiveBytes += n
		}
		if o.held(now) {
			b.HeldObjectGenerations++
		}
		if o.StorageClass != "STANDARD" {
			b.OtherClassBytes += n
		}
		created, _ := retentionTime(o.TimeCreated)
		if !created.Before(now.Add(-24 * time.Hour)) {
			b.CreatedLast24HoursBytes += n
		}
	}
	return b, nil
}

// retentionStep names a retention refusal ("<name> step N") that still
// matches errRetention. A named cause, a deadline, a cancellation or a failed
// read's fixed kind and source nest in the name; provider text never does.
func retentionStep(name string, step int, cause error) error {
	named, _ := stagedStep(name, step, cause).(stagedError)
	return refusalError{errRetention, named.stage}
}

// PreviewRetention reads original storage identities and all observed object
// generations, then classifies supported PBM objects without invoking PBM.
func (c *ReadClient) PreviewRetention(ctx context.Context, o RetentionOptions) (DeploymentRetention, error) {
	// Refusals are numbered in source order ("retention preview step N"); a
	// refusal after the observation's context ended also names its deadline
	// or cancellation.
	fail := func(step int, err error) (DeploymentRetention, error) {
		if err == nil && ctx != nil {
			err = ctx.Err()
		}
		return DeploymentRetention{}, retentionStep("retention preview", step, err)
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || o.ForecastSeconds <= 0 || o.ForecastSeconds > 366*86400 || o.NewBytesPerBucket < 0 {
		return fail(1, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, observation.MaxEvidenceLifetime)
	defer cancel()
	started := c.clock().UTC()
	until := started.Add(c.evidenceTTL)
	r, err := readRetentionRecords(o.Directory, o.ApplyOperationID, started)
	if err != nil {
		return fail(2, err)
	}
	scope := r.status.verify.approval.Scope()
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != r.status.verify.number {
		return fail(3, err)
	}
	var snapshots [2]retentionStorage
	for i, t := range r.targets {
		snapshots[i], err = c.readRetentionStorage(ctx, t)
		if err != nil {
			return fail(4, err)
		}
	}
	at := c.clock().UTC()
	snapshot, unknown, err := classifyRetentionObjects(ctx, snapshots[0], r.prefix, r.replica, r.member, at, func(ctx context.Context, obj retentionObject) ([]byte, error) {
		created, _ := retentionTime(obj.TimeCreated)
		return c.readRestoreObject(ctx, scope.Account, scope.Project, r.targets[0].Bucket, r.prefix+"/", RestoreObject{Bucket: r.targets[0].Bucket, Name: obj.Name, Size: obj.Size, CRC32C: obj.CRC32C, Generation: obj.Generation, TimeCreated: created})
	})
	if err != nil {
		return fail(5, err)
	}
	report := DeploymentRetention{Schema: "DeploymentRetentionV1", Environment: scope.Environment, Project: scope.Project, OperationID: o.ApplyOperationID, Policy: r.policy, UnclassifiedLiveObjects: unknown, ForecastSeconds: o.ForecastSeconds, NewBytesPerBucket: o.NewBytesPerBucket, Limitations: []string{"no deletion authority or savings credit; no automatic retention enforcement", "forecast prices observed Standard capacity plus explicit new bytes in each bucket for the full interval; excludes transfer, API operations, discounts and unknown bytes", "created-in-24-hours bytes count only generations still observed; this is not net growth or a complete write history", "PBM metadata and object ranges are not a restore proof or a live database catalogue; verify locks, retained recovery points and DR before manual maintenance", "noncurrent, soft-deleted, unclassified and historical-prefix objects are preserved outside overdue candidates"}}
	for _, s := range snapshots {
		summary, err := summarizeRetentionStorage(s, at)
		if err != nil {
			return fail(6, err)
		}
		if summary.OtherClassBytes == 0 {
			if summary.LiveBytes > math.MaxInt64-o.NewBytesPerBucket {
				return fail(7, err)
			}
			catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: scope.Account, Project: scope.Project, Region: summary.Location, Service: pricing.StorageCatalogService})
			if err != nil {
				return fail(8, err)
			}
			cost, err := catalog.PriceRegionalStandardStorage(pricing.RegionalStandardStorageUsage{Seconds: o.ForecastSeconds, LiveBytes: summary.LiveBytes + o.NewBytesPerBucket, NoncurrentBytes: summary.NoncurrentBytes, SoftDeletedBytes: summary.SoftDeletedBytes}, c.clock().UTC())
			if err != nil {
				return fail(9, err)
			}
			amount, err := cost.Micros(c.clock().UTC())
			if err != nil {
				return fail(10, err)
			}
			summary.ForecastCost, summary.ForecastMicros = cost.JSON(), &amount
		} else {
			report.Limitations = append(report.Limitations, "bucket "+summary.Name+" contains non-Standard objects; its cost is unavailable")
		}
		if !summary.SoftDeletedComplete {
			report.Limitations = append(report.Limitations, "bucket "+summary.Name+" has no active soft-delete policy; older soft-deleted generations cannot be enumerated and are unpriced")
		}
		report.Buckets = append(report.Buckets, summary)
	}
	for i, t := range r.targets {
		after, err := c.readRetentionStorage(ctx, t)
		if err != nil || !sameRetentionStorage(snapshots[i], after) {
			return fail(11, err)
		}
	}
	common, err = c.readSDKIdentity(ctx, common)
	now := c.clock().UTC()
	if err != nil || common.projectNumber != r.status.verify.number || ctx.Err() != nil || now.Before(started) || !now.Before(until) || !r.status.unchanged(o.Directory) {
		return fail(12, err)
	}
	snapshot.ObservedAt = now
	report.Preview, err = retention.Build(r.policy, snapshot)
	if err != nil {
		return fail(13, err)
	}
	report.ObservedAt, report.ValidUntil = now, until
	if len(unknown) > 0 {
		report.Limitations = append(report.Limitations, "unclassified live objects require manual investigation and are excluded from overdue candidates")
	}
	// Hold reasons are informational strings, never executable command arguments.
	for _, hold := range report.Policy.Holds {
		if strings.ContainsAny(hold.Reason, "\r\n") {
			return fail(14, err)
		}
	}
	if !report.FreshAt(now) {
		return fail(15, err)
	}
	return report, nil
}
