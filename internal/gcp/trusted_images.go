// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"time"
)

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

func parseTrustedImagePolicy(raw []byte, publisher string) ([]byte, error) {
	return bootreview.CanonicalTrustedImagePolicy(raw, publisher)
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
	document, err := json.Marshal(bootreview.TrustedImagePolicyDocument{Schema: "TrustedImagePolicyV1", Account: account, Project: project, Publisher: publisher, ObservedAt: started, ValidUntil: until, EffectivePolicy: original})
	if err != nil {
		return fail()
	}
	return TrustedImagePolicy{account, project, publisher, started, until, document}, nil
}
