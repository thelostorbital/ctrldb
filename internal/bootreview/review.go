// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package bootreview validates saved, public boot review data without provider
// access. Its values prove neither live observation nor mutation authority.
package bootreview

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrInvalid = errors.New("invalid boot review data")

// MaxMetadataEvidenceLifetime bounds inherited boot metadata review evidence.
// The provider reader (internal/gcp) uses this same bound, so a VM insert can
// finish the final ownership check and its own pre-dispatch revalidation at
// live latency (about 25-40 seconds each). A one-minute bound expired before
// dispatch in attempt43 (2026-10-17). Every deployment still re-reads the
// metadata and expiry still refuses the insert.
const MaxMetadataEvidenceLifetime = 3 * time.Minute

var accountPattern = regexp.MustCompile(`^[^[:space:]@]+@[^[:space:]@]+$`)
var projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var namePattern = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
var zonePattern = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type ImageRequest struct {
	Account, Project, ImageProject, Family string
	BootDiskGiB                            int64
}

type Image struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	SelfLink          string          `json:"selfLink"`
	Family            string          `json:"family"`
	CreationTimestamp time.Time       `json:"creationTimestamp"`
	Status            string          `json:"status"`
	Architecture      string          `json:"architecture"`
	DiskSizeGb        string          `json:"diskSizeGb"`
	Deprecated        json.RawMessage `json:"deprecated,omitempty"`
	GuestOsFeatures   []struct {
		Type string `json:"type"`
	} `json:"guestOsFeatures"`
}

type ImageDocument struct {
	Schema       string          `json:"schema"`
	ImageProject string          `json:"imageProject"`
	Image        json.RawMessage `json:"image"`
	ObservedAt   time.Time       `json:"observedAt"`
	ValidUntil   time.Time       `json:"validUntil"`
}
type MetadataDocument struct {
	Schema     string    `json:"schema"`
	Account    string    `json:"account"`
	Project    string    `json:"project"`
	Zone       string    `json:"zone"`
	SHA256     string    `json:"sha256"`
	ObservedAt time.Time `json:"observedAt"`
	ValidUntil time.Time `json:"validUntil"`
}

// ValidateImage checks projected image data, not its provenance. Provider
// adapters must separately enforce their strict response decoding rules.
func ValidateImage(w Image, r ImageRequest, now time.Time) error {
	size, err := strconv.ParseInt(w.DiskSizeGb, 10, 64)
	id, idErr := strconv.ParseUint(w.ID, 10, 64)
	path := "projects/" + r.ImageProject + "/global/images/" + w.Name
	link := w.SelfLink == "https://www.googleapis.com/compute/v1/"+path || w.SelfLink == "https://compute.googleapis.com/compute/v1/"+path
	if err != nil || strconv.FormatInt(size, 10) != w.DiskSizeGb || size <= 0 || size > r.BootDiskGiB || idErr != nil || id == 0 || strconv.FormatUint(id, 10) != w.ID || !namePattern.MatchString(w.Name) || w.Family != r.Family || w.Status != "READY" || w.Architecture != "X86_64" || w.CreationTimestamp.IsZero() || w.CreationTimestamp.After(now) || len(w.Deprecated) != 0 || !link || len(w.GuestOsFeatures) == 0 || len(w.GuestOsFeatures) > 32 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, f := range w.GuestOsFeatures {
		if f.Type == "" || seen[f.Type] {
			return ErrInvalid
		}
		seen[f.Type] = true
	}
	if !seen["UEFI_COMPATIBLE"] {
		return ErrInvalid
	}
	return nil
}

// InspectImage validates canonical saved review data only. It cannot construct
// the provider adapter's opaque live image pin.
func InspectImage(document []byte, r ImageRequest, at time.Time) (time.Time, error) {
	var d ImageDocument
	if len(document) == 0 || len(document) > 16384 || json.Unmarshal(document, &d) != nil {
		return time.Time{}, ErrInvalid
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, document) || d.Schema != "BootImagePinV1" || d.ImageProject != r.ImageProject || d.ObservedAt.IsZero() || d.ObservedAt.Location() != time.UTC || d.ValidUntil.Location() != time.UTC || !d.ValidUntil.After(d.ObservedAt) || d.ValidUntil.Sub(d.ObservedAt) > observation.MaxEvidenceLifetime || at.Before(d.ObservedAt) || !at.Before(d.ValidUntil) {
		return time.Time{}, ErrInvalid
	}
	var image Image
	if json.Unmarshal(d.Image, &image) != nil || ValidateImage(image, r, d.ObservedAt) != nil {
		return time.Time{}, ErrInvalid
	}
	raw, err := json.Marshal(image)
	if err != nil || !bytes.Equal(raw, d.Image) {
		return time.Time{}, ErrInvalid
	}
	return d.ValidUntil, nil
}

// InspectMetadata checks a saved receipt's scope and window, not provider truth.
// Apply must repeat live observation and compare the exact metadata digest.
func InspectMetadata(data []byte, account, project, zone string, now time.Time) (time.Time, error) {
	var p MetadataDocument
	if len(data) == 0 || len(data) > 4096 || json.Unmarshal(data, &p) != nil {
		return time.Time{}, ErrInvalid
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, data) || p.Schema != "BootMetadataReviewV1" || !accountPattern.MatchString(p.Account) || !projectPattern.MatchString(p.Project) || !zonePattern.MatchString(p.Zone) || p.Account != account || p.Project != project || p.Zone != zone || !hashPattern.MatchString(p.SHA256) || p.ObservedAt.IsZero() || p.ObservedAt.Location() != time.UTC || p.ValidUntil.Location() != time.UTC || !p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.Sub(p.ObservedAt) > MaxMetadataEvidenceLifetime || now.IsZero() || now.Before(p.ObservedAt) || !now.Before(p.ValidUntil) {
		return time.Time{}, ErrInvalid
	}
	return p.ValidUntil, nil
}
