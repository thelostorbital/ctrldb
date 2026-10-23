// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowVersions = errors.New("escrow version metadata unavailable, ambiguous or mismatched")

// EscrowVersionClaim comes from a separately authenticated host receipt. The
// controller must never fill it by reading the secret value. The hash remains a
// host claim: Secret Manager metadata cannot verify the value's SHA-256.
type EscrowVersionClaim struct {
	Key                string `json:"key"`
	Version            string `json:"version"`
	HostReportedSHA256 string `json:"hostReportedSHA256"`
}

type EscrowVersionRequest struct {
	Configuration config.ProvisioningConfiguration
	StartedAt     time.Time
	Versions      []EscrowVersionClaim
}

type escrowVersionMetadata struct {
	Key                string    `json:"key"`
	Version            string    `json:"version"`
	CreatedAt          time.Time `json:"createdAt"`
	Etag               string    `json:"etag"`
	HostReportedSHA256 string    `json:"hostReportedSHA256"`
	InventorySHA256    string    `json:"inventorySHA256"`
}

// EscrowVersionObservation is metadata evidence only. Store its host-reported
// hashes only in private control evidence, never public docs. It does not prove
// host receipt authenticity, secret contents, IAM protections or recoverability.
type EscrowVersionObservation struct {
	data                   []byte
	digest                 string
	observedAt, validUntil time.Time
}

func (o EscrowVersionObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowVersionObservation) SHA256() string { return o.digest }
func (o EscrowVersionObservation) FreshAt(now time.Time) bool {
	return o.digest != "" && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// ObserveEscrowVersions checks every version, including disabled/destroyed ones,
// in two passes for each exact parent. Standalone readers perform two provider
// reads; long operations may reuse the first result within readDedupWindow.
// The pinned SDK paginates without a filter/limit. Any observed error or drift
// rejects the entire observation; it cannot authorize retry
// of an uncertain addVersion. No access, add, disable or destroy call is exposed.
func (client *ReadClient) ObserveEscrowVersions(ctx context.Context, account string, request EscrowVersionRequest) (EscrowVersionObservation, error) {
	return client.observeEscrowVersions(ctx, account, request, false)
}

// ObserveEscrowStepVersion reads one exact authenticated step's version. Its
// distinct schema and single entry cannot satisfy the four-version readback
// required for complete escrow. It never reads payloads or retries a write.
func (client *ReadClient) ObserveEscrowStepVersion(ctx context.Context, account string, request EscrowVersionRequest) (EscrowVersionObservation, error) {
	return client.observeEscrowVersions(ctx, account, request, true)
}

func (client *ReadClient) observeEscrowVersions(ctx context.Context, account string, request EscrowVersionRequest, singleStep bool) (EscrowVersionObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	started := client.clock().UTC()
	if started.IsZero() || request.StartedAt.IsZero() || request.StartedAt.After(started) {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	desired, err := host.RenderProvisionedEscrow(request.Configuration)
	count, schema := 4, "EscrowVersionMetadataV1"
	if singleStep {
		count, schema = 1, "EscrowStepVersionMetadataV1"
	}
	if err != nil || len(request.Versions) != count {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	claims := make(map[string]EscrowVersionClaim, 4)
	for _, claim := range request.Versions {
		if _, exists := claims[claim.Key]; exists || !iamSHA256Pattern.MatchString(claim.HostReportedSHA256) {
			return EscrowVersionObservation{}, errEscrowVersions
		}
		claims[claim.Key] = claim
	}
	targets := make([]host.EscrowSecret, 0, count)
	for _, target := range desired.Secrets() {
		claim, ok := claims[target.Key]
		if !ok && singleStep {
			continue
		}
		if !ok || !escrowVersionCandidate(claim.Version, target.Name) {
			return EscrowVersionObservation{}, errEscrowVersions
		}
		targets = append(targets, target)
	}
	if len(targets) != count {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: request.Configuration.Project()})
	if err != nil {
		return EscrowVersionObservation{}, err
	}
	metadata := make([]escrowVersionMetadata, count)
	for round := 0; round < 2; round++ {
		for i, target := range targets {
			claim := claims[target.Key]
			if _, _, ok := escrowVersionIdentity(claim.Version, target.Name, common.projectNumber); !ok {
				return EscrowVersionObservation{}, errEscrowVersions
			}
			name := strings.TrimPrefix(target.Name, "projects/"+common.project+"/secrets/")
			raw, err := client.run(ctx, "EscrowSecretVersions", globalArguments(common, "secrets", "versions", "list", name, "--format="+escrowVersionsProjection))
			if err != nil {
				return EscrowVersionObservation{}, err
			}
			parsed, err := parseEscrowVersions(raw, target, common.projectNumber, desired.ReplicationRegions(), claim, request.StartedAt, started)
			if err != nil || (round > 0 && parsed != metadata[i]) {
				return EscrowVersionObservation{}, errEscrowVersions
			}
			metadata[i] = parsed
		}
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	wire := struct {
		Schema              string                  `json:"schema"`
		Account             string                  `json:"account"`
		Project             string                  `json:"project"`
		ConfigurationSHA256 string                  `json:"configurationSHA256"`
		StartedAt           time.Time               `json:"startedAt"`
		ObservedAt          time.Time               `json:"observedAt"`
		ValidUntil          time.Time               `json:"validUntil"`
		Versions            []escrowVersionMetadata `json:"versions"`
		HostValuesVerified  bool                    `json:"hostValuesVerified"`
		ProtectionVerified  bool                    `json:"protectionVerified"`
	}{schema, account, common.project, desired.SHA256(), request.StartedAt.UTC(), started, started.Add(client.evidenceTTL), metadata, false, false}
	data, err := json.Marshal(wire)
	if err != nil {
		return EscrowVersionObservation{}, errEscrowVersions
	}
	return EscrowVersionObservation{data: data, digest: backupHash(data), observedAt: started, validUntil: wire.ValidUntil}, nil
}

const escrowVersionsProjection = "json(name,createTime,state,etag,clientSpecifiedPayloadChecksum,replicationStatus,destroyTime,scheduledDestroyTime)"

type escrowVersionWire struct {
	Name             string     `json:"name"`
	Created          time.Time  `json:"createTime"`
	State            string     `json:"state"`
	Etag             string     `json:"etag"`
	Checksum         bool       `json:"clientSpecifiedPayloadChecksum"`
	Destroyed        *time.Time `json:"destroyTime,omitempty"`
	ScheduledDestroy *time.Time `json:"scheduledDestroyTime,omitempty"`
	Replication      struct {
		Automatic   *struct{} `json:"automatic,omitempty"`
		UserManaged *struct {
			Replicas []struct {
				Location string `json:"location"`
			} `json:"replicas"`
		} `json:"userManaged,omitempty"`
	} `json:"replicationStatus"`
}

func escrowVersionCandidate(name, parent string) bool {
	pieces := strings.Split(name, "/")
	target := strings.Split(parent, "/")
	if len(pieces) != 6 || len(target) != 4 || pieces[0] != "projects" || pieces[2] != "secrets" || pieces[3] != target[3] || pieces[4] != "versions" || (pieces[1] != target[1] && !iamUniqueIDPattern.MatchString(pieces[1])) {
		return false
	}
	number, err := strconv.ParseUint(pieces[5], 10, 64)
	return err == nil && number > 0 && strconv.FormatUint(number, 10) == pieces[5]
}

func escrowVersionIdentity(name, parent, projectNumber string) (uint64, string, bool) {
	if !escrowVersionCandidate(name, parent) || !iamUniqueIDPattern.MatchString(projectNumber) {
		return 0, "", false
	}
	pieces := strings.Split(name, "/")
	if pieces[1] != strings.Split(parent, "/")[1] && pieces[1] != projectNumber {
		return 0, "", false
	}
	number, _ := strconv.ParseUint(pieces[5], 10, 64)
	return number, "projects/" + projectNumber + "/secrets/" + pieces[3] + "/versions/" + pieces[5], true
}

func parseEscrowVersions(raw []byte, target host.EscrowSecret, projectNumber string, regions []string, claim EscrowVersionClaim, after, now time.Time) (escrowVersionMetadata, error) {
	invalid := escrowVersionMetadata{}
	if claim.Key != target.Key || !iamSHA256Pattern.MatchString(claim.HostReportedSHA256) || after.IsZero() || now.IsZero() || after.After(now) || len(regions) == 0 || !backupAuditExactJSON(raw, "name createTime state etag clientSpecifiedPayloadChecksum replicationStatus destroyTime scheduledDestroyTime automatic userManaged replicas location") {
		return invalid, errEscrowVersions
	}
	expected, canonical, ok := escrowVersionIdentity(claim.Version, target.Name, projectNumber)
	if !ok {
		return invalid, errEscrowVersions
	}
	var items []escrowVersionWire
	if decodeNetworkProviderJSON(raw, &items) != nil || len(items) == 0 {
		return invalid, errEscrowVersions
	}
	seen := map[uint64]bool{}
	var latest uint64
	var selected *escrowVersionWire
	for i := range items {
		item := &items[i]
		id, name, ok := escrowVersionIdentity(item.Name, target.Name, projectNumber)
		if !ok || seen[id] || item.Created.IsZero() || item.Created.Location() != time.UTC || item.Created.After(now) || len(item.Etag) < 3 || len(item.Etag) > 256 || item.Etag[0] != '"' || item.Etag[len(item.Etag)-1] != '"' || strings.ContainsAny(item.Etag, "\r\n\t") {
			return invalid, errEscrowVersions
		}
		seen[id] = true
		item.Name = name
		if item.State != "ENABLED" && item.State != "DISABLED" && item.State != "DESTROYED" {
			return invalid, errEscrowVersions
		}
		if item.Destroyed != nil && (item.State != "DESTROYED" || item.Destroyed.Before(item.Created) || item.Destroyed.After(now)) {
			return invalid, errEscrowVersions
		}
		if item.State == "DESTROYED" && item.Destroyed == nil {
			return invalid, errEscrowVersions
		}
		if item.ScheduledDestroy != nil && (item.State != "DISABLED" || !item.ScheduledDestroy.After(item.Created)) {
			return invalid, errEscrowVersions
		}
		if item.State == "ENABLED" && id > latest {
			latest = id
		}
		if id == expected {
			selected = item
		}
	}
	if selected == nil || latest != expected || selected.State != "ENABLED" || selected.Name != canonical || selected.Created.Before(after) || !selected.Checksum || selected.Replication.Automatic != nil || selected.Replication.UserManaged == nil {
		return invalid, errEscrowVersions
	}
	actual := []string{}
	for _, replica := range selected.Replication.UserManaged.Replicas {
		actual = append(actual, replica.Location)
	}
	slices.Sort(actual)
	expectedRegions := append([]string(nil), regions...)
	slices.Sort(expectedRegions)
	if !slices.Equal(actual, expectedRegions) {
		return invalid, errEscrowVersions
	}
	slices.SortFunc(items, func(a, b escrowVersionWire) int {
		x, _, _ := escrowVersionIdentity(a.Name, target.Name, projectNumber)
		y, _, _ := escrowVersionIdentity(b.Name, target.Name, projectNumber)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
		return 0
	})
	canonicalInventory, err := json.Marshal(items)
	if err != nil {
		return invalid, errEscrowVersions
	}
	// Re-find the selected row after sorting; the earlier pointer is not stable.
	for _, item := range items {
		if item.Name == canonical {
			return escrowVersionMetadata{target.Key, canonical, item.Created, item.Etag, claim.HostReportedSHA256, backupHash(canonicalInventory)}, nil
		}
	}
	return invalid, errEscrowVersions
}
