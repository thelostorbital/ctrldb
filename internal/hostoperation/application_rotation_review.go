// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var rotationReviewProfile = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}[a-z0-9]$`)

var rotationReviewAccount = regexp.MustCompile(`^[^[:space:]@]+@[^[:space:]@]+$`)
var rotationReviewEnvironment = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseApplicationRotationReview validates canonical rotation review evidence
// before ownership acquisition. It grants no mutation authority and does not
// authenticate the observation: admission must still bind original history and
// independently refresh ownership, database, protection and secret state.
func ParseApplicationRotationReview(raw []byte, now time.Time) (ApplicationRotationReview, error) {
	fail := func() (ApplicationRotationReview, error) {
		return ApplicationRotationReview{}, ErrApplicationRotationRequest
	}
	if len(raw) == 0 || len(raw) > MaxApplicationRotationRequestBytes || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var v ApplicationRotationReview
	if json.Unmarshal(raw, &v) != nil {
		return fail()
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) || !rotationReviewEnvironment.MatchString(v.Environment) || len(v.Account) > 254 || !rotationReviewAccount.MatchString(v.Account) {
		return fail()
	}
	for _, r := range v.Account {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fail()
		}
	}
	for _, hash := range []string{v.ApplyCompletionSHA256, v.EnrollmentSHA256, v.SecretMetadataSHA256, v.ProtectionSHA256, v.Observation.AuthorizationSHA256, v.Observation.ConfigurationSHA256, v.Observation.OriginalReceiptSHA256} {
		if !hashPattern.MatchString(hash) || hash == strings.Repeat("0", 64) {
			return fail()
		}
	}
	if !operationPattern.MatchString(v.OperationID) || !operationPattern.MatchString(v.ApplyOperationID) || v.OperationID == v.ApplyOperationID || !v.Observation.Resources.valid() || !rotationReviewProfile.MatchString(v.Profile) || (v.ActiveUser != v.Profile+"-a" && v.ActiveUser != v.Profile+"-b") || (v.StandbyUser != v.Profile+"-a" && v.StandbyUser != v.Profile+"-b") || v.ActiveUser == v.StandbyUser || v.Secret != "projects/"+v.Observation.Resources.Project+"/secrets/ctrldb-"+v.Environment+"-app-"+v.Profile {
		return fail()
	}
	lifetime, ok := rotationReviewLifetime(v)
	if !ok {
		return fail()
	}
	if v.CreatedAt.IsZero() || v.CreatedAt.Location() != time.UTC || v.ValidUntil.Location() != time.UTC || !v.CreatedAt.Before(v.ValidUntil) || v.ValidUntil.After(v.CreatedAt.Add(lifetime)) || now.Before(v.CreatedAt) || !now.Before(v.ValidUntil) {
		return fail()
	}
	o := v.Observation
	if o.Schema != "HostApplicationUsersV1" || !reportTime(o.ObservedAt, v.CreatedAt.Add(-time.Minute), v.CreatedAt.Add(time.Nanosecond), v.CreatedAt) || o.ValidUntil.Location() != time.UTC || !v.CreatedAt.Before(o.ValidUntil) || o.ValidUntil.After(o.ObservedAt.Add(30*time.Second)) || len(o.Pairs) == 0 || len(o.Pairs) > 8 {
		return fail()
	}
	selected := 0
	names := map[string]bool{}
	for _, pair := range o.Pairs {
		if names[pair.Profile] {
			return fail()
		}
		names[pair.Profile] = true
		if pair.Profile != v.Profile {
			continue
		}
		selected++
		active, standby := pair.A, pair.B
		if v.ActiveUser == pair.B.User {
			active, standby = pair.B, pair.A
		}
		if active.User != v.ActiveUser || standby.User != v.StandbyUser || active.State != "active" || standby.State != "authorizationLocked" || active.UserID == standby.UserID {
			return fail()
		}
	}
	if selected != 1 {
		return fail()
	}
	return v, nil
}
