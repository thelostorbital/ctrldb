// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

type bootMetadataReview struct {
	Schema     string    `json:"schema"`
	Account    string    `json:"account"`
	Project    string    `json:"project"`
	Zone       string    `json:"zone"`
	SHA256     string    `json:"sha256"`
	ObservedAt time.Time `json:"observedAt"`
	ValidUntil time.Time `json:"validUntil"`
}

// JSON is a public-data review receipt. It contains no metadata values and
// cannot reconstruct live evidence, permission, or a provider revision fence.
func (p BootMetadataEvidence) JSON() []byte {
	if p.digest == "" {
		return nil
	}
	data, _ := json.Marshal(bootMetadataReview{"BootMetadataReviewV1", p.account, p.project, p.zone, p.digest, p.observedAt, p.validUntil})
	return data
}

// InspectBootMetadataDocument checks a saved receipt's scope and window, not
// provider truth. Apply must repeat the live observation and compare its digest.
func InspectBootMetadataDocument(data []byte, account, project, zone string, now time.Time) (time.Time, error) {
	fail := func() (time.Time, error) {
		return time.Time{}, &ReadError{kind: ReadFailureSchema, source: "boot metadata review"}
	}
	var p bootMetadataReview
	if len(data) == 0 || len(data) > 4096 || json.Unmarshal(data, &p) != nil {
		return fail()
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, data) || p.Schema != "BootMetadataReviewV1" || !accountPattern.MatchString(p.Account) || !iamProjectIDPattern.MatchString(p.Project) || !bootMetadataZonePattern.MatchString(p.Zone) || p.Account != account || p.Project != project || p.Zone != zone || !iamSHA256Pattern.MatchString(p.SHA256) || p.ObservedAt.IsZero() || p.ObservedAt.Location() != time.UTC || p.ValidUntil.Location() != time.UTC || !p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.Sub(p.ObservedAt) > time.Minute || now.IsZero() || now.Before(p.ObservedAt) || !now.Before(p.ValidUntil) {
		return fail()
	}
	return p.ValidUntil, nil
}
