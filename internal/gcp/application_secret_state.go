// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var errApplicationSecretState = errors.New("application secret metadata unavailable, changed or mismatched")

// ApplicationSecretStateRequest pins original creation custody and the exact
// enabled versions from authenticated provisioning/rotation receipts. Never
// populate these fields from the metadata being checked. One enabled version
// is normal; two are allowed only when both are explicitly pinned for handover.
// This input is not evidence of receipt authenticity or mutation authority.
type ApplicationSecretStateRequest struct {
	Configuration   config.ProvisioningConfiguration
	Profile         string
	Original        EscrowSinkIdentity
	EnabledVersions []EscrowVersionClaim
	LatestVersion   string
}

type applicationSecretState struct {
	Sink            escrowSinkMetadata      `json:"sink"`
	PolicySHA256    string                  `json:"policySHA256"`
	RoleSHA256      string                  `json:"roleSHA256"`
	InventorySHA256 string                  `json:"inventorySHA256"`
	Enabled         []escrowVersionMetadata `json:"enabled"`
	LatestVersion   string                  `json:"latestVersion"`
}

// ApplicationSecretStateObservation proves only provider metadata and direct
// IAM configuration. It does not read payloads, prove effective/inherited access,
// authenticate original custody, or authorize publication or version retirement.
type ApplicationSecretStateObservation struct {
	data                   []byte
	digest, stateSHA       string
	observedAt, validUntil time.Time
}

func (o ApplicationSecretStateObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o ApplicationSecretStateObservation) SHA256() string { return o.digest }

// StateSHA256 omits observation timestamps so a fresh read can be compared to
// reviewed state without treating an old observation as current evidence.
func (o ApplicationSecretStateObservation) StateSHA256() string { return o.stateSHA }
func (o ApplicationSecretStateObservation) FreshAt(now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && iamSHA256Pattern.MatchString(o.stateSHA) && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// MatchesRotationReview compares fresh metadata with the separately approved
// review. It cannot authenticate that review or prove a version's payload/user.
func (o ApplicationSecretStateObservation) MatchesRotationReview(review hostoperation.ApplicationRotationReview, now time.Time) bool {
	if !o.FreshAt(now) || now.Before(review.CreatedAt) || !now.Before(review.ValidUntil) || review.SecretMetadataSHA256 != o.stateSHA {
		return false
	}
	// Legacy V1 matching checks metadata bindings only. A lifecycle review
	// must also carry its complete validated policy; neither path authenticates
	// review provenance or grants a mutation capability.
	switch review.Schema {
	case "ApplicationRotationReviewV1":
		if review.Lifecycle != nil {
			return false
		}
	case "ApplicationRotationReviewV2":
		raw, err := json.Marshal(review)
		if err != nil {
			return false
		}
		if _, err := hostoperation.ParseApplicationRotationReview(raw, now); err != nil {
			return false
		}
	default:
		return false
	}
	var wire struct {
		Schema              string                 `json:"schema"`
		Account             string                 `json:"account"`
		ProjectNumber       string                 `json:"projectNumber"`
		ConfigurationSHA256 string                 `json:"configurationSHA256"`
		Profile             string                 `json:"profile"`
		State               applicationSecretState `json:"state"`
	}
	return json.Unmarshal(o.data, &wire) == nil && wire.Schema == "ApplicationSecretStateV1" && wire.Account == review.Account && wire.ProjectNumber == review.Observation.Resources.ProjectNumber && wire.ConfigurationSHA256 == review.Observation.ConfigurationSHA256 && wire.Profile == review.Profile && wire.State.Sink.Identity.Name == review.Secret && strings.HasPrefix(review.Secret, "projects/"+review.Observation.Resources.Project+"/secrets/ctrldb-"+review.Environment+"-app-")
}

func applicationSecretTarget(r ApplicationSecretStateRequest, now time.Time) (host.AccessConfiguration, host.AccessProfile, error) {
	fail := func() (host.AccessConfiguration, host.AccessProfile, error) {
		return host.AccessConfiguration{}, host.AccessProfile{}, errApplicationSecretState
	}
	desired, err := host.RenderProvisionedAccess(r.Configuration)
	if err != nil || !iamValidUTC(now) || !iamValidUTC(r.Original.CreatedAt) || now.Before(r.Original.CreatedAt) || len(r.EnabledVersions) < 1 || len(r.EnabledVersions) > 2 {
		return fail()
	}
	for _, p := range desired.Profiles() {
		if p.Name != r.Profile {
			continue
		}
		if r.Original.Key != "access-"+p.Name || r.Original.Name != p.Secret || !escrowVersionCandidate(r.LatestVersion, p.Secret) {
			return fail()
		}
		seen := map[string]bool{}
		found := false
		for _, v := range r.EnabledVersions {
			if v.Key != r.Original.Key || !escrowVersionCandidate(v.Version, p.Secret) || !iamSHA256Pattern.MatchString(v.HostReportedSHA256) || v.HostReportedSHA256 == strings.Repeat("0", 64) || seen[v.Version] {
				return fail()
			}
			seen[v.Version] = true
			found = found || v.Version == r.LatestVersion
		}
		if !found {
			return fail()
		}
		return desired, p, nil
	}
	return fail()
}

func applicationSecretPolicy(raw []byte, desired host.AccessConfiguration, p host.AccessProfile) (string, error) {
	if !backupAuditExactJSON(raw, "bindings role members etag version") {
		return "", errApplicationSecretState
	}
	policy, err := iamParsePolicy(raw)
	if err != nil || len(policy.Bindings) != 2 {
		return "", errApplicationSecretState
	}
	writerRole := IAMCustomRoleName(desired.Project(), desired.RoleID())
	writer, readers := false, false
	for _, b := range policy.Bindings {
		if b.Condition != nil {
			return "", errApplicationSecretState
		}
		switch b.Role {
		case writerRole:
			writer = slices.Equal(b.Members, []string{"serviceAccount:" + desired.Writer()})
		case "roles/secretmanager.secretAccessor":
			readers = slices.Equal(b.Members, p.Readers)
		default:
			return "", errApplicationSecretState
		}
	}
	if !writer || !readers {
		return "", errApplicationSecretState
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return "", errApplicationSecretState
	}
	return backupHash(canonical), nil
}

func parseApplicationSecretState(metadata, policy, versions, latest []byte, desired host.AccessConfiguration, p host.AccessProfile, r ApplicationSecretStateRequest, number, roleSHA string, now time.Time) (applicationSecretState, error) {
	fail := func() (applicationSecretState, error) { return applicationSecretState{}, errApplicationSecretState }
	inventory, err := parseGrowthSecretInventory(metadata, versions, r.Original, number, r.Configuration.Environment(), "application", desired.ReplicationRegions(), now)
	if err != nil || inventory.Enabled != int64(len(r.EnabledVersions)) || !iamSHA256Pattern.MatchString(roleSHA) {
		return fail()
	}
	policySHA, err := applicationSecretPolicy(policy, desired, p)
	if err != nil {
		return fail()
	}
	claims := map[string]EscrowVersionClaim{}
	for _, claim := range r.EnabledVersions {
		_, name, ok := escrowVersionIdentity(claim.Version, p.Secret, number)
		if !ok || claims[name].Version != "" {
			return fail()
		}
		claim.Version = name
		claims[name] = claim
	}
	_, latestName, ok := escrowVersionIdentity(r.LatestVersion, p.Secret, number)
	if !ok || claims[latestName].Version == "" {
		return fail()
	}
	var rows []escrowVersionWire
	if decodeNetworkProviderJSON(versions, &rows) != nil {
		return fail()
	}
	state := applicationSecretState{Sink: inventory.Secret, PolicySHA256: policySHA, RoleSHA256: roleSHA, InventorySHA256: inventory.VersionsSHA256, LatestVersion: latestName}
	var selected []byte
	for _, row := range rows {
		_, name, ok := escrowVersionIdentity(row.Name, p.Secret, number)
		if !ok {
			return fail()
		}
		if row.State != "ENABLED" {
			continue
		}
		claim, known := claims[name]
		if !known || !row.Checksum {
			return fail()
		}
		state.Enabled = append(state.Enabled, escrowVersionMetadata{claim.Key, name, row.Created, row.Etag, claim.HostReportedSHA256, inventory.VersionsSHA256})
		if name == latestName {
			selected, _ = json.Marshal([]escrowVersionWire{row})
		}
	}
	if len(state.Enabled) != len(claims) || len(selected) == 0 {
		return fail()
	}
	// Google's latest alias selects the most recently created version, not the
	// newest enabled version. Read its metadata explicitly; never access payloads.
	// https://docs.cloud.google.com/secret-manager/docs/reference/rpc/google.cloud.secretmanager.v1
	latestList := append([]byte{'['}, latest...)
	latestList = append(latestList, ']')
	observedLatest, err := parseGrowthSecretInventory(metadata, latestList, r.Original, number, r.Configuration.Environment(), "application", desired.ReplicationRegions(), now)
	expectedLatest, expectedErr := parseGrowthSecretInventory(metadata, selected, r.Original, number, r.Configuration.Environment(), "application", desired.ReplicationRegions(), now)
	if err != nil || expectedErr != nil || observedLatest.Enabled != 1 || observedLatest.VersionsSHA256 != expectedLatest.VersionsSHA256 {
		return fail()
	}
	slices.SortFunc(state.Enabled, func(a, b escrowVersionMetadata) int { return strings.Compare(a.Version, b.Version) })
	return state, nil
}

// ObserveApplicationSecretState brackets two complete secret/policy/version
// reads with authenticated project reads and three exact writer-role reads.
// Every read bypasses operation read reuse. No filter or limit hides versions;
// the pinned SDK exhausts pagination. Any drift fails the complete observation.
func (c *ReadClient) ObserveApplicationSecretState(ctx context.Context, account string, r ApplicationSecretStateRequest) (ApplicationSecretStateObservation, error) {
	fail := func() (ApplicationSecretStateObservation, error) {
		return ApplicationSecretStateObservation{}, errApplicationSecretState
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return fail()
	}
	r.EnabledVersions = slices.Clone(r.EnabledVersions)
	started := c.clock().UTC()
	desired, p, err := applicationSecretTarget(r, started)
	if err != nil {
		return fail()
	}
	definition, err := IAMEscrowWriterRole(r.Configuration.Environment())
	if err != nil || definition.ID != desired.RoleID() {
		return fail()
	}
	ttl := min(c.evidenceTTL, time.Minute)
	until, last := started.Add(ttl), started
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), ttl)
	defer cancel()
	current := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until)
		last = now
		return ok
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: desired.Project()})
	if err != nil || !current() {
		return fail()
	}
	id := strings.TrimPrefix(p.Secret, "projects/"+desired.Project()+"/secrets/")
	var state applicationSecretState
	var roleSHA string
	readRole := func() bool {
		var raw []byte
		var err error
		if c.googleIdentity != nil {
			raw, err = c.googleCustomRole(ctx, common, desired.RoleID())
		} else {
			raw, err = c.run(ctx, "application secret writer role", globalArguments(common, "iam", "roles", "describe", desired.RoleID(), "--format=json"))
		}
		if err != nil || !current() {
			return false
		}
		digest, err := parseEscrowRole(raw, common.project, definition)
		if err != nil || (roleSHA != "" && digest != roleSHA) {
			return false
		}
		roleSHA = digest
		return true
	}
	for round := 0; round < 2; round++ {
		if !readRole() {
			return fail()
		}
		metadata, err := c.run(ctx, "application secret metadata", globalArguments(common, "secrets", "describe", id, "--format=json"))
		if err != nil || !current() {
			return fail()
		}
		policy, err := c.run(ctx, "application secret policy", globalArguments(common, "secrets", "get-iam-policy", id, "--format=json"))
		if err != nil || !current() {
			return fail()
		}
		versions, err := c.run(ctx, "application secret versions", globalArguments(common, "secrets", "versions", "list", id, "--format="+escrowVersionsProjection))
		if err != nil || !current() {
			return fail()
		}
		latest, err := c.run(ctx, "application latest version metadata", globalArguments(common, "secrets", "versions", "describe", "latest", "--secret="+id, "--format="+escrowVersionsProjection))
		if err != nil || !current() {
			return fail()
		}
		observed, err := parseApplicationSecretState(metadata, policy, versions, latest, desired, p, r, common.projectNumber, roleSHA, last)
		if err != nil || (round > 0 && !sameGrowthRecord(observed, state)) {
			return fail()
		}
		state = observed
	}
	if !readRole() {
		return fail()
	}
	after, _, err := c.readIdentity(ctx, commandContext{account: account, project: desired.Project()})
	if err != nil || after.projectNumber != common.projectNumber || !current() {
		return fail()
	}
	stable, err := json.Marshal(state)
	if err != nil {
		return fail()
	}
	stateSHA := backupHash(stable)
	data, err := json.Marshal(struct {
		Schema                  string                 `json:"schema"`
		Account                 string                 `json:"account"`
		ProjectNumber           string                 `json:"projectNumber"`
		ConfigurationSHA256     string                 `json:"configurationSHA256"`
		Profile                 string                 `json:"profile"`
		StateSHA256             string                 `json:"stateSHA256"`
		State                   applicationSecretState `json:"state"`
		ObservedAt              time.Time              `json:"observedAt"`
		ValidUntil              time.Time              `json:"validUntil"`
		PayloadsVerified        bool                   `json:"payloadsVerified"`
		EffectiveAccessVerified bool                   `json:"effectiveAccessVerified"`
		MutationAuthorized      bool                   `json:"mutationAuthorized"`
	}{"ApplicationSecretStateV1", account, common.projectNumber, desired.SHA256(), p.Name, stateSHA, state, started, until, false, false, false})
	if err != nil || !current() {
		return fail()
	}
	return ApplicationSecretStateObservation{data, backupHash(data), stateSHA, started, until}, nil
}
