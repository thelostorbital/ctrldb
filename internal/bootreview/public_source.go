// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package bootreview

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

type TrustedImagePolicyDocument struct {
	Schema, Account, Project, Publisher string
	ObservedAt, ValidUntil              time.Time
	EffectivePolicy                     json.RawMessage
}
type PublicBootSourceDocument struct {
	Schema, Account, Project, ImageProject, Family string
	Image, EffectivePolicy                         json.RawMessage
	ObservedAt, ValidUntil                         time.Time
}

func reviewWindow(start, end, at time.Time) bool {
	return !start.IsZero() && start.Location() == time.UTC && end.Location() == time.UTC && end.After(start) && end.Sub(start) <= observation.MaxEvidenceLifetime && !at.Before(start) && at.Before(end)
}

// InspectPublicSource checks saved review data, never live truth or authority.
// Every nested observation is bound to the exact separately reviewed image and
// destination, and the outer window may only shorten the constituent windows.
func InspectPublicSource(raw []byte, r ImageRequest, image []byte, at time.Time) (time.Time, error) {
	fail := func() (time.Time, error) { return time.Time{}, ErrInvalid }
	if len(raw) == 0 || len(raw) > 128<<10 || r.ImageProject != "ubuntu-os-cloud" || r.Family != "ubuntu-2204-lts" || !accountPattern.MatchString(r.Account) || !projectPattern.MatchString(r.Project) {
		return fail()
	}
	var d PublicBootSourceDocument
	if json.Unmarshal(raw, &d) != nil {
		return fail()
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(raw, canonical) || d.Schema != "PublicBootSourceV1" || d.Account != r.Account || d.Project != r.Project || d.ImageProject != r.ImageProject || d.Family != r.Family || !bytes.Equal(d.Image, image) || !reviewWindow(d.ObservedAt, d.ValidUntil, at) {
		return fail()
	}
	imageUntil, err := InspectImage(d.Image, r, at)
	if err != nil || d.ValidUntil.After(imageUntil) {
		return fail()
	}
	var pin ImageDocument
	if json.Unmarshal(d.Image, &pin) != nil || pin.ObservedAt.Before(d.ObservedAt) {
		return fail()
	}
	var p TrustedImagePolicyDocument
	if json.Unmarshal(d.EffectivePolicy, &p) != nil {
		return fail()
	}
	encoded, err := json.Marshal(p)
	if err != nil || !bytes.Equal(encoded, d.EffectivePolicy) || p.Schema != "TrustedImagePolicyV1" || p.Account != r.Account || p.Project != r.Project || p.Publisher != r.ImageProject || !reviewWindow(p.ObservedAt, p.ValidUntil, at) || p.ObservedAt.Before(d.ObservedAt) || d.ValidUntil.After(p.ValidUntil) {
		return fail()
	}
	policy, err := CanonicalTrustedImagePolicy(p.EffectivePolicy, r.ImageProject)
	if err != nil || !bytes.Equal(policy, p.EffectivePolicy) {
		return fail()
	}
	return d.ValidUntil, nil
}

// MatchPublicSource compares a saved review at its original review time with a
// current provider receipt, allowing new
// observation timestamps. Every image field and the effective policy must
// remain identical. This comparison alone cannot establish provider truth.
func MatchPublicSource(saved, current []byte, r ImageRequest, reviewedAt, at time.Time) error {
	var before, after PublicBootSourceDocument
	if json.Unmarshal(saved, &before) != nil || json.Unmarshal(current, &after) != nil {
		return ErrInvalid
	}
	if _, err := InspectPublicSource(saved, r, before.Image, reviewedAt); err != nil {
		return err
	}
	if _, err := InspectPublicSource(current, r, after.Image, at); err != nil {
		return err
	}
	var oldImage, newImage ImageDocument
	var oldPolicy, newPolicy TrustedImagePolicyDocument
	if json.Unmarshal(before.Image, &oldImage) != nil || json.Unmarshal(after.Image, &newImage) != nil || json.Unmarshal(before.EffectivePolicy, &oldPolicy) != nil || json.Unmarshal(after.EffectivePolicy, &newPolicy) != nil {
		return ErrInvalid
	}
	if !bytes.Equal(oldImage.Image, newImage.Image) || !bytes.Equal(oldPolicy.EffectivePolicy, newPolicy.EffectivePolicy) {
		return ErrInvalid
	}
	return nil
}
