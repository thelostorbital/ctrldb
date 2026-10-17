// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
)

type BootMetadataEvidence struct {
	account, project, zone string
	observedAt, validUntil time.Time
	digest                 string
}

func (p BootMetadataEvidence) SHA256() string { return p.digest }
func (p BootMetadataEvidence) FreshFor(account, project, zone string, now time.Time) bool {
	return p.digest != "" && p.account == account && p.project == project && p.zone == zone && !now.Before(p.observedAt) && now.Before(p.validUntil)
}

var bootMetadataZonePattern = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)

const zonalBootKeysProjection = "--format=json(fingerprint,zone,metadata.items.list(show=keys))"
const zonalBootCountProjection = "--format=json(fingerprint,zone,metadata.items.len())"

type zonalBootWire struct {
	Fingerprint string `json:"fingerprint"`
	Zone        string `json:"zone"`
	Metadata    *struct {
		Items json.RawMessage `json:"items"`
	} `json:"metadata,omitempty"`
}

func parseZonalBootProjection(raw []byte, project, zone string) (zonalBootWire, error) {
	var w zonalBootWire
	if len(raw) > 65536 || decodeNetworkProviderJSON(raw, &w) != nil || !metadataFingerprintPattern.MatchString(w.Fingerprint) || !computeSelfLinkMatches(w.Zone, "projects/"+project+"/zones/"+zone) {
		return w, errInvalidJSON
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["fingerprint"] == nil || fields["zone"] == nil {
		return w, errInvalidJSON
	}
	for k := range fields {
		if k != "fingerprint" && k != "zone" && k != "metadata" {
			return w, errInvalidJSON
		}
	}
	if metadata, ok := fields["metadata"]; ok {
		var nested map[string]json.RawMessage
		if json.Unmarshal(metadata, &nested) != nil || len(nested) != 1 || nested["items"] == nil || w.Metadata == nil {
			return w, errInvalidJSON
		}
	}
	return w, nil
}
func parseZonalBootMetadata(keysRaw, countRaw []byte, project, zone string) ([]byte, error) {
	keys, err := parseZonalBootProjection(keysRaw, project, zone)
	if err != nil {
		return nil, err
	}
	count, err := parseZonalBootProjection(countRaw, project, zone)
	if err != nil || keys.Fingerprint != count.Fingerprint || keys.Zone != count.Zone || (keys.Metadata == nil) != (count.Metadata == nil) {
		return nil, errInvalidJSON
	}
	list := []string{}
	if keys.Metadata != nil {
		var joined string
		var total int
		if json.Unmarshal(keys.Metadata.Items, &joined) != nil || json.Unmarshal(count.Metadata.Items, &total) != nil || total < 0 || total > 128 || bytes.Equal(count.Metadata.Items, []byte("null")) || bytes.Equal(keys.Metadata.Items, []byte("null")) {
			return nil, errInvalidJSON
		}
		if joined != "" {
			list = strings.Split(joined, ",")
		}
		if len(list) != total || !sort.StringsAreSorted(list) {
			return nil, errInvalidJSON
		}
		for i, key := range list {
			if !allowedBootMetadataKey(key) || i > 0 && key == list[i-1] {
				return nil, errInvalidJSON
			}
		}
	}
	return json.Marshal(struct {
		Fingerprint string   `json:"fingerprint"`
		Zone        string   `json:"zone"`
		Keys        []string `json:"keys"`
	}{keys.Fingerprint, keys.Zone, list})
}

// ObserveBootMetadata repeats BOTH inheritance scopes. The SDK projects only
// key names/counts and fingerprints into CtrlDB, not metadata values. A matching
// fingerprint binds the zonal key-list and count projections. This is bounded
// observation, not an atomic provider fence, IAM proof or creation authority.
// All four instance-level security overrides remain required at execution.
// bootMetadataEvidenceLifetime bounds inherited boot metadata evidence. A VM
// insert must complete the protocol's final ownership check and the insert's
// own pre-dispatch revalidation inside it; each takes about 25-40 seconds at
// live latency, so a one-minute bound expired before dispatch (attempt43,
// 2026-10-17). Expiry still refuses the insert and every deployment re-reads
// the metadata; only the window between that read and dispatch is wider.
const bootMetadataEvidenceLifetime = bootreview.MaxMetadataEvidenceLifetime

func (c *ReadClient) ObserveBootMetadata(ctx context.Context, account, project, zone string) (BootMetadataEvidence, error) {
	fail := func() (BootMetadataEvidence, error) {
		return BootMetadataEvidence{}, &ReadError{kind: ReadFailureIdentity, source: "inherited boot metadata requires review"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !accountPattern.MatchString(account) || !iamProjectIDPattern.MatchString(project) || !bootMetadataZonePattern.MatchString(zone) {
		return fail()
	}
	start := c.clock().UTC()
	if start.IsZero() {
		return fail()
	}
	ttl := c.evidenceTTL
	if ttl > bootMetadataEvidenceLifetime {
		ttl = bootMetadataEvidenceLifetime
	}
	until := start.Add(ttl)
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: project, zone: zone})
	if err != nil {
		return BootMetadataEvidence{}, err
	}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.run(ctx, "project boot metadata keys", append(globalArguments(common, "compute", "project-info", "describe"), projectBootProjection))
		if err != nil {
			return BootMetadataEvidence{}, err
		}
		projectData, err := parseProjectBootMetadata(raw, project)
		if err != nil {
			return fail()
		}
		args := globalArguments(common, "compute", "project-zonal-metadata", "describe", "--zone="+zone)
		keys, err := c.run(ctx, "zonal boot metadata keys", append(append([]string(nil), args...), zonalBootKeysProjection))
		if err != nil {
			return BootMetadataEvidence{}, err
		}
		count, err := c.run(ctx, "zonal boot metadata key count", append(append([]string(nil), args...), zonalBootCountProjection))
		if err != nil {
			return BootMetadataEvidence{}, err
		}
		zonalData, err := parseZonalBootMetadata(keys, count, project, zone)
		if err != nil {
			return fail()
		}
		snapshot, err := json.Marshal(struct {
			Project json.RawMessage
			Zone    json.RawMessage
		}{projectData, zonalData})
		if err != nil || pass > 0 && !bytes.Equal(previous, snapshot) {
			return fail()
		}
		previous = snapshot
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(start) || !now.Before(until) {
		return fail()
	}
	digest := sha256.Sum256(previous)
	return BootMetadataEvidence{account, project, zone, start, until, hex.EncodeToString(digest[:])}, nil
}
