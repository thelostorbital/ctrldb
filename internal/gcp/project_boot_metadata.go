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
	"time"
)

// ProjectBootMetadata observes only metadata keys and a revision fingerprint;
// values may contain credentials and are excluded from SDK output to CtrlDB. This
// is not VM creation authority or a fence against later project metadata edits.
// The approved instance profile must still override OS Login, project SSH keys,
// legacy endpoints and serial access exactly as rendered by provisioning.
type ProjectBootMetadata struct {
	account, project       string
	observedAt, validUntil time.Time
	digest                 string
}

func (p ProjectBootMetadata) SHA256() string { return p.digest }
func (p ProjectBootMetadata) FreshFor(account, project string, now time.Time) bool {
	return p.digest != "" && p.account == account && p.project == project && !now.Before(p.observedAt) && now.Before(p.validUntil)
}

type projectBootWire struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Metadata struct {
		Fingerprint string `json:"fingerprint"`
		Items       []struct {
			Key string `json:"key"`
		} `json:"items,omitempty"`
	} `json:"commonInstanceMetadata"`
}

const projectBootProjection = "--format=json(id,name,commonInstanceMetadata.fingerprint,commonInstanceMetadata.items.key)"

var metadataFingerprintPattern = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{1,256}$`)

func parseProjectBootMetadata(raw []byte, project string) ([]byte, error) {
	var w projectBootWire
	if len(raw) > 65536 || decodeNetworkProviderJSON(raw, &w) != nil || !validNetworkID(w.ID) || w.Name != project || !metadataFingerprintPattern.MatchString(w.Metadata.Fingerprint) || len(w.Metadata.Items) > 128 {
		return nil, errInvalidJSON
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["id"] == nil || fields["name"] == nil || fields["commonInstanceMetadata"] == nil {
		return nil, errInvalidJSON
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal(fields["commonInstanceMetadata"], &metadata) != nil || metadata["fingerprint"] == nil {
		return nil, errInvalidJSON
	}
	for k := range metadata {
		if k != "fingerprint" && k != "items" {
			return nil, errInvalidJSON
		}
	}
	var items []map[string]json.RawMessage
	if rawItems, ok := metadata["items"]; ok {
		if bytes.Equal(bytes.TrimSpace(rawItems), []byte("null")) || json.Unmarshal(rawItems, &items) != nil {
			return nil, errInvalidJSON
		}
	}
	seen := map[string]bool{}
	for i, item := range w.Metadata.Items {
		if len(items[i]) != 1 || items[i]["key"] == nil || seen[item.Key] {
			return nil, errInvalidJSON
		}
		seen[item.Key] = true
		// Only keys whose effects are disabled or explicitly overridden by the
		// supported instance profile are admitted. Unknown guest-agent/cloud-init
		// keys require investigation; do not attempt an incomplete script blacklist.
		if !allowedBootMetadataKey(item.Key) {
			return nil, errInvalidJSON
		}
	}
	return json.Marshal(w)
}
func (c *ReadClient) ObserveProjectBootMetadata(ctx context.Context, account, project string) (ProjectBootMetadata, error) {
	fail := func() (ProjectBootMetadata, error) {
		return ProjectBootMetadata{}, &ReadError{kind: ReadFailureIdentity, source: "project boot metadata requires review"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !accountPattern.MatchString(account) || !iamProjectIDPattern.MatchString(project) {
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
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: project})
	if err != nil {
		return ProjectBootMetadata{}, err
	}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.run(ctx, "project boot metadata keys", append(globalArguments(common, "compute", "project-info", "describe"), projectBootProjection))
		if err != nil {
			return ProjectBootMetadata{}, err
		}
		normalized, err := parseProjectBootMetadata(raw, project)
		if err != nil || pass > 0 && !bytes.Equal(previous, normalized) {
			return fail()
		}
		previous = normalized
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(start) || !now.Before(until) {
		return fail()
	}
	digest := sha256.Sum256(previous)
	return ProjectBootMetadata{account, project, start, until, hex.EncodeToString(digest[:])}, nil
}

func allowedBootMetadataKey(key string) bool {
	switch key {
	case "ssh-keys", "enable-oslogin", "block-project-ssh-keys", "disable-legacy-endpoints", "serial-port-enable":
		return true
	}
	return false
}
