// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

const trustedImageConstraint = "constraints/compute.trustedImageProjects"

// TrustedImagePolicy proves only the destination project's effective publisher
// restriction. It does NOT grant image IAM access, disk creation permission,
// operator approval, or custody. Missing policy data is never an allow result.
type TrustedImagePolicy struct {
	account, project, publisher string
	observedAt, validUntil      time.Time
	document                    []byte
}

func (p TrustedImagePolicy) JSON() []byte { return bytes.Clone(p.document) }
func (p TrustedImagePolicy) FreshFor(account, project, publisher string, now time.Time) bool {
	return len(p.document) > 0 && p.account == account && p.project == project && p.publisher == publisher && !now.Before(p.observedAt) && now.Before(p.validUntil)
}

type trustedImagePolicyWire struct {
	Constraint string `json:"constraint"`
	Version    int    `json:"version,omitempty"`
	ListPolicy struct {
		AllValues     string   `json:"allValues,omitempty"`
		AllowedValues []string `json:"allowedValues,omitempty"`
		DeniedValues  []string `json:"deniedValues,omitempty"`
	} `json:"listPolicy"`
}

// Effective policy is already resolved by the provider. Hierarchy expressions,
// unresolved inheritance, conditional/new policy versions and unknown fields
// are refused rather than interpreted as a permissive default.
// https://docs.cloud.google.com/resource-manager/reference/rest/v1/Policy
func parseTrustedImagePolicy(raw []byte, publisher string) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errInvalidJSON }
	if !iamProjectIDPattern.MatchString(publisher) || len(raw) == 0 || len(raw) > 64<<10 {
		return fail()
	}
	var wire trustedImagePolicyWire
	if decodeNetworkProviderJSON(raw, &wire) != nil || wire.Constraint != trustedImageConstraint || wire.Version != 0 {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	for k, v := range fields {
		if (k != "constraint" && k != "version" && k != "listPolicy") || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	var list map[string]json.RawMessage
	if json.Unmarshal(fields["listPolicy"], &list) != nil || len(list) == 0 {
		return fail()
	}
	for k, v := range list {
		if (k != "allValues" && k != "allowedValues" && k != "deniedValues") || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	policy := wire.ListPolicy
	if policy.AllValues == "ALLOW" || policy.AllValues == "DENY" {
		if len(list) != 1 || policy.AllValues != "ALLOW" {
			return fail()
		}
	} else {
		if policy.AllValues != "" && policy.AllValues != "ALL_VALUES_UNSPECIFIED" {
			return fail()
		}
		if len(policy.AllowedValues)+len(policy.DeniedValues) == 0 {
			return fail()
		}
		allowed := len(policy.AllowedValues) == 0
		for index, values := range [][]string{policy.AllowedValues, policy.DeniedValues} {
			seen := map[string]bool{}
			for _, v := range values {
				v = strings.TrimPrefix(v, "is:")
				if !strings.HasPrefix(v, "projects/") || !iamProjectIDPattern.MatchString(strings.TrimPrefix(v, "projects/")) || seen[v] {
					return fail()
				}
				seen[v] = true
				if v == "projects/"+publisher {
					if index == 1 {
						return fail()
					}
					allowed = true
				}
			}
		}
		if !allowed {
			return fail()
		}
	}
	return json.Marshal(wire)
}

// ObserveTrustedImagePolicy reads the effective policy twice under one bounded
// credential/project observation. It performs no writes or permission fallback.
// The caller still needs independent source-image access and exact image proof.
func (c *ReadClient) ObserveTrustedImagePolicy(ctx context.Context, account, project, publisher string) (TrustedImagePolicy, error) {
	fail := func() (TrustedImagePolicy, error) {
		return TrustedImagePolicy{}, &ReadError{kind: ReadFailureIdentity, source: "trusted image policy"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !accountPattern.MatchString(account) || !iamProjectIDPattern.MatchString(project) || !iamProjectIDPattern.MatchString(publisher) {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: project})
	if err != nil {
		return TrustedImagePolicy{}, err
	}
	var original []byte
	for pass := 0; pass < 2; pass++ {
		args := append(globalArguments(common, "resource-manager", "org-policies", "describe", "compute.trustedImageProjects"), "--effective", "--format=json")
		raw, err := c.run(ctx, "trusted image policy", args)
		if err != nil {
			return TrustedImagePolicy{}, err
		}
		policy, err := parseTrustedImagePolicy(raw, publisher)
		if err != nil || pass > 0 && !bytes.Equal(policy, original) {
			return fail()
		}
		original = policy
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema, Account, Project, Publisher string
		ObservedAt, ValidUntil              time.Time
		EffectivePolicy                     json.RawMessage
	}{"TrustedImagePolicyV1", account, project, publisher, started, until, original})
	if err != nil {
		return fail()
	}
	return TrustedImagePolicy{account, project, publisher, started, until, document}, nil
}
