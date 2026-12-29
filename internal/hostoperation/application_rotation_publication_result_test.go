// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestApplicationRotationPublicationReceipt(t *testing.T) {
	root, _, request, now, history := rotationPublishedFixture(t)
	p := &rotationPreparationState{requestSHA256: request.SHA256(), publicationAttempted: true}
	values := []any{&history.preparation, &history.prepared, &history.credentialIntent, &history.credentialResult, &history.publication, &history.result}
	links := []*string{&history.prepared.IntentSHA256, &history.credentialIntent.PreparedSHA256, &history.credentialResult.IntentSHA256, &history.publication.CredentialProofSHA256, &history.result.IntentSHA256}
	for index, value := range values {
		if err := p.write(root, index, value); err != nil {
			t.Fatal(err)
		}
		if index < len(links) {
			*links[index] = maintenanceDigest(p.files[index].data)
		}
	}
	// This fixture tests receipt linking only. Production obtains preparation
	// from the native assembler after original-history validation.
	preparation := ApplicationRotationPreparationResult{Schema: "HostApplicationRotationPreparationResultV1", RequestSHA256: request.SHA256(), CredentialResultSHA256: history.publication.CredentialProofSHA256, RecordedAt: history.credentialResult.RecordedAt}
	previous, started := history.publication.PreviousVersion, history.publication.StartedAt
	receipt, err := p.completedPublication(root, request, preparation, previous, started, now)
	if err != nil {
		t.Fatal("assemble publication receipt", err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, fault := range []string{"none", "schema", "request", "proof", "previous", "same-version", "foreign-version", "version-alias", "key", "payload", "etag", "zero-time", "timezone", "before-command", "before-intent", "after-record", "after-completion", "future-completion", "expired", "renewed-request", "preparation-request", "preparation-proof", "preparation-time", "intent-digest", "result-digest"} {
		t.Run(fault, func(t *testing.T) {
			r, prep, req := receipt, preparation, request
			completed, checkNow := now, now
			switch fault {
			case "schema":
				r.Schema = "future"
			case "request":
				r.RequestSHA256 = strings.Repeat("b", 64)
			case "proof":
				r.CredentialProofSHA256 = strings.Repeat("b", 64)
			case "previous":
				r.PreviousVersion.Etag = `"other"`
			case "same-version":
				r.PublishedVersion.Version = previous.Version
			case "foreign-version":
				r.PublishedVersion.Version = "projects/999/secrets/foreign/versions/2"
			case "version-alias":
				r.PublishedVersion.Version += "0a"
			case "key":
				r.PublishedVersion.Key = "app-foreign"
			case "payload":
				r.PublishedVersion.SHA256 = strings.Repeat("0", 64)
			case "etag":
				r.PublishedVersion.Etag = ""
			case "zero-time":
				r.StartedAt = time.Time{}
			case "timezone":
				r.StartedAt = r.StartedAt.In(time.FixedZone("offset", 3600))
			case "before-command":
				r.StartedAt = started.Add(-time.Nanosecond)
			case "before-intent":
				r.PublishedVersion.AddedAt = started.Add(-time.Nanosecond)
			case "after-record":
				r.PublishedVersion.AddedAt = r.RecordedAt.Add(time.Nanosecond)
			case "after-completion":
				r.RecordedAt = now.Add(time.Nanosecond)
			case "future-completion":
				completed = now.Add(time.Nanosecond)
			case "expired":
				checkNow = request.request.ValidUntil
			case "renewed-request":
				wire := request.request
				wire.IssuedAt = wire.IssuedAt.Add(time.Millisecond)
				var err error
				req, err = ParseApplicationRotationRequest(rotationRequestBytes(t, wire), wire.IssuedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "preparation-request":
				prep.RequestSHA256 = strings.Repeat("b", 64)
			case "preparation-proof":
				prep.CredentialResultSHA256 = strings.Repeat("b", 64)
			case "preparation-time":
				prep.RecordedAt = started.Add(time.Nanosecond)
			}
			// Rehash mutated fields so semantic rejection cannot rely on a stale
			// checksum. Only the final two cases deliberately corrupt hashes.
			intent := rotationPublicationIntent{"HostApplicationRotationPublicationIntentV1", r.RequestSHA256, r.CredentialProofSHA256, r.PreviousVersion, request.request.Review.Secret, r.PublishedVersion.SHA256, r.StartedAt}
			r.IntentSHA256 = maintenanceDigest(marshal(intent))
			r.PublicationSHA256 = maintenanceDigest(marshal(rotationPublicationResult{"HostApplicationRotationPublicationResultV1", r.IntentSHA256, r.PublishedVersion, r.RecordedAt}))
			if fault == "intent-digest" {
				r.IntentSHA256 = strings.Repeat("b", 64)
			}
			if fault == "result-digest" {
				r.PublicationSHA256 = strings.Repeat("b", 64)
			}
			if r.MatchesPreparation(req, prep, previous, started, completed, checkNow) != (fault == "none") {
				t.Fatal("publication receipt binding")
			}
		})
	}
	for _, fault := range []string{"nil", "not-attempted", "missing-record", "changed-inode"} {
		t.Run(fault, func(t *testing.T) {
			copyState := *p
			candidate := &copyState
			switch fault {
			case "nil":
				candidate = nil
			case "not-attempted":
				candidate.publicationAttempted = false
			case "missing-record":
				candidate.files[5] = nil
			case "changed-inode":
				name := rotationPreparationNames[5]
				if root.Rename(name, "saved-publication.json") != nil || root.WriteFile(name, p.files[5].data, 0600) != nil {
					t.Fatal("replace record")
				}
			}
			if result, err := candidate.completedPublication(root, request, preparation, previous, started, now); err == nil || result.Schema != "" {
				t.Fatal("unretained publication accepted")
			}
		})
	}
}
