// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
)

type bootMetadataReview = bootreview.MetadataDocument

// JSON is a public-data review receipt. It contains no metadata values and
// cannot reconstruct live evidence, permission, or a provider revision fence.
func (p BootMetadataEvidence) JSON() []byte {
	if p.digest == "" {
		return nil
	}
	data, _ := json.Marshal(bootMetadataReview{Schema: "BootMetadataReviewV1", Account: p.account, Project: p.project, Zone: p.zone, SHA256: p.digest, ObservedAt: p.observedAt, ValidUntil: p.validUntil})
	return data
}

// InspectBootMetadataDocument checks a saved receipt's scope and window, not
// provider truth. Apply must repeat the live observation and compare its digest.
func InspectBootMetadataDocument(data []byte, account, project, zone string, now time.Time) (time.Time, error) {
	until, err := bootreview.InspectMetadata(data, account, project, zone, now)
	if err != nil {
		return time.Time{}, &ReadError{kind: ReadFailureSchema, source: "boot metadata review"}
	}
	return until, nil
}
