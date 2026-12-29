// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// validVersionWrite checks one reported secret version against its exact
// parent, key and the permit window.
func validVersionWrite(version EscrowVersionWrite, parent, key, projectNumber string, after, until, now time.Time) bool {
	parts := strings.Split(parent, "/")
	if len(parts) != 4 {
		return false
	}
	prefix := "projects/" + projectNumber + "/secrets/" + parts[3] + "/versions/"
	suffix := strings.TrimPrefix(version.Version, prefix)
	number, err := strconv.ParseUint(suffix, 10, 64)
	return err == nil && number > 0 && strconv.FormatUint(number, 10) == suffix && strings.HasPrefix(version.Version, prefix) && version.Key == key && hashPattern.MatchString(version.SHA256) && reportTime(version.AddedAt, after, until, now) && len(version.Etag) >= 3 && len(version.Etag) <= 256 && version.Etag[0] == '"' && version.Etag[len(version.Etag)-1] == '"' && !strings.ContainsAny(version.Etag, "\r\n\t")
}

// ValidateAccessReceipt checks a host access report against the permit and
// the manifest-derived configuration. A successful report must cover every
// profile in order, each with a created user whose private proof passed.
// accessFailedStage admits only the fixed hyphenated step names GrantAccess
// reports, never free text.
var accessFailedStage = regexp.MustCompile(`^[a-z]+(-[a-z]+){0,9}$`)

func (v *SignedAccessProtection) ValidateAccessReceipt(raw []byte, desired host.AccessConfiguration, operationID string, succeeded bool, now time.Time) error {
	if !operationPattern.MatchString(operationID) || v == nil || len(v.evidence) == 0 || now.IsZero() || now.Location() != time.UTC || len(raw) == 0 || len(raw) > 32<<10 {
		return errAccess
	}
	var r AccessReceipt
	if json.Unmarshal(raw, &r) != nil {
		return errAccess
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errAccess
	}
	empty, _ := json.Marshal(AccessReceipt{})
	if !succeeded && bytes.Equal(raw, empty) {
		return nil
	}
	p := v.permit
	profiles := desired.Profiles()
	if desired.ManifestRevision() != p.ManifestSHA256 || desired.SHA256() != p.ConfigurationSHA256 || r.Schema != "HostAccessWriteV3" || r.ClaimSHA256 != p.ClaimSHA256 || r.ConfigurationSHA256 != p.ConfigurationSHA256 || r.ProtectionSHA256 != p.ProtectionSHA256 || r.Complete != succeeded || (succeeded && r.FailedStage != "") || (r.FailedStage != "" && !accessFailedStage.MatchString(r.FailedStage)) || !reportTime(r.StartedAt, p.ObservedAt, p.ValidUntil, now) || r.Profiles == nil || len(r.Profiles) > len(profiles) || (succeeded && len(r.Profiles) != len(profiles)) {
		return errAccess
	}
	if r.CA.Version == "" {
		if succeeded || len(r.Profiles) != 0 {
			return errAccess
		}
		return nil
	}
	if !validVersionWrite(r.CA, desired.CASecret(), "ca", p.ProjectNumber, r.StartedAt, p.ValidUntil, now) {
		return errAccess
	}
	previous := r.CA.AddedAt
	identities := map[string]bool{}
	for i, got := range r.Profiles {
		want := profiles[i]
		last := i == len(r.Profiles)-1
		if got.Profile != want.Name || got.User != want.User || (!got.Created && (got.Identity != (hostmongo.ApplicationUserState{}) || got.Proof != (hostmongo.ApplicationAccessProof{}) || got.Standby != (hostmongo.ApplicationUserState{}))) {
			return errAccess
		}
		if got.Secret.Version == "" {
			// Only the final, failed profile may lack its secret version.
			if succeeded || !last || got.Created {
				return errAccess
			}
			continue
		}
		if !validVersionWrite(got.Secret, want.Secret, "app-"+want.Name, p.ProjectNumber, previous, p.ValidUntil, now) {
			return errAccess
		}
		previous = got.Secret.AddedAt
		if got.Created {
			if !validAccessIdentity(got.Identity, want, operationID, "active", previous, p.ValidUntil, now) || identities[got.Identity.UserID] {
				return errAccess
			}
			identities[got.Identity.UserID] = true
			previous = got.Identity.ObservedAt
		}
		proved := got.Created && validAccessProof(got, want, previous, p.ValidUntil, now)
		if proved {
			previous = got.Proof.ObservedAt
		}
		standbyPresent := got.Standby != (hostmongo.ApplicationUserState{})
		if standbyPresent {
			standby := want
			standby.User = want.StandbyUser
			if !proved || !validAccessIdentity(got.Standby, standby, operationID, "authorizationLocked", previous, p.ValidUntil, now) || identities[got.Standby.UserID] {
				return errAccess
			}
			identities[got.Standby.UserID] = true
			previous = got.Standby.ObservedAt
		}
		if (succeeded || !last) && (!proved || !standbyPresent) {
			return errAccess
		}
	}
	return nil
}

func validAccessProof(got AccessProfileReceipt, want host.AccessProfile, after, until, now time.Time) bool {
	f := got.Proof
	address, err := netip.ParseAddr(f.Address)
	minimum := want.Databases[0]
	return err == nil && address.Is4() && address.IsPrivate() && f.User == want.User && f.Database == minimum && f.Authenticated && f.WriteReadVerified == (want.Role == "readWrite") && f.WrongPasswordRefused && f.AdminReadRefused && reportTime(f.ObservedAt, after, until, now)
}

// The claim's operation is supplied by the authenticated controller context,
// never inferred from the receipt. This identity becomes the original user
// reference for later maintenance; names alone cannot establish continuity.
func validAccessIdentity(state hostmongo.ApplicationUserState, want host.AccessProfile, operationID, stateName string, after, until, now time.Time) bool {
	id, err := hex.DecodeString(state.UserID)
	return err == nil && len(id) == 16 && state.UserID != strings.Repeat("0", 32) && hex.EncodeToString(id) == state.UserID && state.User == want.User && state.AuthDB == "admin" && state.OperationID == operationID && state.State == stateName && hashPattern.MatchString(state.DocumentSHA256) && reportTime(state.ObservedAt, after, until, now)
}
