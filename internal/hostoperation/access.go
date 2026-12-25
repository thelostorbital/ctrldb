// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errAccess = errors.New("host application access incomplete or refused; preserve original claim and investigate")

// AccessProtectionPermit may be issued only after the access secrets, their
// secret-level IAM, the application firewall, original host identity and
// continuous environment ownership are verified, like an escrow permit.
type AccessProtectionPermit struct {
	Schema              string    `json:"schema"`
	ClaimSHA256         string    `json:"claimSHA256"`
	ManifestSHA256      string    `json:"manifestSHA256"`
	ConfigurationSHA256 string    `json:"configurationSHA256"`
	ProtectionSHA256    string    `json:"protectionSHA256"`
	ProjectNumber       string    `json:"projectNumber"`
	ObservedAt          time.Time `json:"observedAt"`
	ValidUntil          time.Time `json:"validUntil"`
}

type SignedAccessProtection struct {
	permit    AccessProtectionPermit
	keySHA256 string
	evidence  []byte
}

// VerifyAccessPermit requires the controller key the original claim pins.
func VerifyAccessPermit(trustedKey, document, signature []byte, now time.Time) (*SignedAccessProtection, error) {
	if len(trustedKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 4096 || !ed25519.Verify(ed25519.PublicKey(trustedKey), document, signature) {
		return nil, errAccess
	}
	var p AccessProtectionPermit
	if json.Unmarshal(document, &p) != nil {
		return nil, errAccess
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || !validAccessPermit(p, now) {
		return nil, errAccess
	}
	evidence, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}{"HostAccessProtectionEvidenceV1", trustedKey, document, signature})
	if err != nil {
		return nil, errAccess
	}
	sum := sha256.Sum256(trustedKey)
	return &SignedAccessProtection{p, hex.EncodeToString(sum[:]), evidence}, nil
}

func validAccessPermit(p AccessProtectionPermit, now time.Time) bool {
	number, err := strconv.ParseUint(p.ProjectNumber, 10, 64)
	return err == nil && number > 0 && strconv.FormatUint(number, 10) == p.ProjectNumber && p.Schema == "HostAccessProtectionV1" && hashPattern.MatchString(p.ClaimSHA256) && hashPattern.MatchString(p.ManifestSHA256) && hashPattern.MatchString(p.ConfigurationSHA256) && hashPattern.MatchString(p.ProtectionSHA256) && !now.IsZero() && !p.ObservedAt.IsZero() && p.ObservedAt.Location() == time.UTC && p.ValidUntil.Location() == time.UTC && !now.Before(p.ObservedAt) && now.Before(p.ValidUntil) && p.ValidUntil.After(p.ObservedAt) && !p.ValidUntil.After(p.ObservedAt.Add(5*time.Minute))
}

func (v *SignedAccessProtection) matches(c *Claim, desired host.AccessConfiguration, now time.Time) bool {
	return v != nil && c != nil && hashPattern.MatchString(c.record.Request.EscrowControllerKeySHA256) && v.keySHA256 == c.record.Request.EscrowControllerKeySHA256 && validAccessPermit(v.permit, now) && v.permit.ClaimSHA256 == c.Digest() && v.permit.ManifestSHA256 == c.record.Request.ManifestSHA256 && desired.ManifestRevision() == c.record.Request.ManifestSHA256 && desired.Project() == c.record.Request.Project && desired.SHA256() != "" && v.permit.ConfigurationSHA256 == desired.SHA256() && !v.permit.ValidUntil.After(c.record.Request.ExpiresAt)
}

// AccessProfileReceipt names the URI secret version written and the private
// connection proof. Digests cover 256-bit random credentials and reveal
// nothing usable; no password or URI is ever recorded.
type AccessProfileReceipt struct {
	Profile  string                           `json:"profile"`
	User     string                           `json:"user"`
	Secret   EscrowVersionWrite               `json:"secret"`
	Created  bool                             `json:"created"`
	Standby  hostmongo.ApplicationUserState   `json:"standby"`
	Identity hostmongo.ApplicationUserState   `json:"identity"`
	Proof    hostmongo.ApplicationAccessProof `json:"proof"`
}

type AccessReceipt struct {
	Schema              string                 `json:"schema"`
	ClaimSHA256         string                 `json:"claimSHA256"`
	ConfigurationSHA256 string                 `json:"configurationSHA256"`
	ProtectionSHA256    string                 `json:"protectionSHA256"`
	StartedAt           time.Time              `json:"startedAt"`
	CA                  EscrowVersionWrite     `json:"ca"`
	Profiles            []AccessProfileReceipt `json:"profiles"`
	Complete            bool                   `json:"complete"`
	// FailedStage names the fixed step that refused a failed run; it is
	// empty on success and never carries provider or credential text.
	FailedStage string `json:"failedStage,omitempty"`
}

// accessAuthority reuses the escrow record and revalidation discipline for a
// different signed configuration.
type accessAuthority struct {
	escrowAuthority
	access       host.AccessConfiguration
	accessPermit *SignedAccessProtection
}

// checkStage runs the custody checks in their fixed order and names the first
// that refused, or returns "" when all pass. A suffix reports context state
// at refusal, not proof of the failure cause.
func (a *accessAuthority) checkStage(ctx context.Context) (stage string) {
	if a == nil || a.state == nil || a.state.claim == nil || ctx == nil {
		return "state"
	}
	defer func() {
		if stage != "" {
			stage = accessContextStage(ctx, stage)
		}
	}()
	switch {
	case ctx.Err() != nil:
		return "context"
	case !a.accessPermit.matches(a.state.claim, a.access, walltime.Now()):
		return "permit"
	case a.state.pbm == nil || a.state.pbm.Revalidate(ctx) != nil:
		return "pbm"
	case a.state.recovery == nil || a.state.recovery.Verify(ctx, walltime.Now()) != nil:
		return "recovery"
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil {
		return "claim"
	}
	if a.verifyRecordsLocked() != nil {
		return "records"
	}
	return ""
}

func accessContextStage(ctx context.Context, stage string) string {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return stage + "-deadline"
	case context.Canceled:
		return stage + "-canceled"
	}
	return stage
}

func (a *accessAuthority) check(ctx context.Context) error {
	if a.checkStage(ctx) != "" {
		return errAccess
	}
	return nil
}

// record writes one host record after a full custody check and returns the
// refusing stage, or "".
func (a *accessAuthority) record(ctx context.Context, name string, value any) string {
	if stage := a.checkStage(ctx); stage != "" {
		return "check-" + stage
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, walltime.Now()) != nil {
		return accessContextStage(ctx, "claim")
	}
	if a.verifyRecordsLocked() != nil {
		return "records"
	}
	if a.writeRecordLocked(name, value) != nil {
		return "write"
	}
	return ""
}

// write adds one version to a host-written secret: intent with the payload
// digest, one POST, then the acknowledgement. It returns the refusing stage.
func (a *accessAuthority) write(ctx context.Context, client *http.Client, key, parent string, value []byte) (EscrowVersionWrite, string) {
	token, err := readEscrowToken(ctx, a.state.claim.metadata, a.access.Writer(), a.accessPermit.permit.ProjectNumber)
	if err != nil {
		return EscrowVersionWrite{}, accessContextStage(ctx, "token")
	}
	sum := sha256.Sum256(value)
	digest := hex.EncodeToString(sum[:])
	at := walltime.Now()
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		Parent      string    `json:"parent"`
		SHA256      string    `json:"sha256"`
		StartedAt   time.Time `json:"startedAt"`
	}{"HostAccessVersionIntentV1", a.state.claim.Digest(), parent, digest, at}
	if stage := a.record(ctx, "host.access."+key+".intent.json", intent); stage != "" {
		return EscrowVersionWrite{}, "intent-" + stage
	}
	if stage := a.checkStage(ctx); stage != "" {
		return EscrowVersionWrite{}, "post-check-" + stage
	}
	version, err := addEscrowVersion(ctx, client, parent, a.accessPermit.permit.ProjectNumber, a.access.ReplicationRegions(), token, value, at)
	if err != nil {
		return EscrowVersionWrite{}, accessContextStage(ctx, "post")
	}
	version.Key, version.SHA256 = key, digest
	if a.recordAcknowledgement("host.access."+key+".result.json", version) != nil {
		return version, "ack"
	}
	if stage := a.checkStage(ctx); stage != "" {
		return version, "ack-check-" + stage
	}
	return version, ""
}

// GrantAccess runs once, after escrow: it publishes the CA certificate, then
// for each profile writes the URI secret version before creating the user, so
// a created credential always has a recoverable record, and proves the
// credential through the private TLS endpoint. It then creates the explicitly
// named standby without roles or a published credential. Nothing is retried.
// A failed receipt names the fixed step that refused in FailedStage.
func (s *InitializedHost) GrantAccess(ctx context.Context, desired host.AccessConfiguration, permit *SignedAccessProtection) (AccessReceipt, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return AccessReceipt{}, errAccess
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.accessAttempted || !s.escrowComplete || s.claim == nil || !s.claim.nativeKernelChecked || s.recovery == nil || s.pbm == nil || s.pbm.authority.storageStepsIncomplete() || permit == nil || !s.privateIP.Is4() || !s.privateIP.IsPrivate() {
		return AccessReceipt{}, errAccess
	}
	ctx, cancel := context.WithDeadline(ctx, permit.permit.ValidUntil)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	a := &accessAuthority{escrowAuthority: escrowAuthority{state: s}, access: desired, accessPermit: permit}
	if a.check(ctx) != nil {
		return AccessReceipt{}, errAccess
	}
	s.accessAttempted = true
	receipt := AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: s.claim.Digest(), ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: permit.permit.ProtectionSHA256, StartedAt: walltime.Now(), Profiles: []AccessProfileReceipt{}}
	fail := func(stage string) (AccessReceipt, error) {
		receipt.Complete, receipt.FailedStage = false, stage
		return receipt, errAccess
	}
	if stage := a.record(ctx, "host.access.protection.json", json.RawMessage(permit.evidence)); stage != "" {
		return fail("protection-record-" + stage)
	}
	if stage := a.record(ctx, "host.access.intent.json", receipt); stage != "" {
		return fail("intent-record-" + stage)
	}
	client := escrowAPIClient()
	defer client.CloseIdleConnections()
	ca, err := a.recoveryValue(ctx, "recovery/ca.pem")
	if err != nil {
		return fail("ca-recovery")
	}
	var stage string
	receipt.CA, stage = a.write(ctx, client, "ca", desired.CASecret(), ca)
	if stage != "" {
		clear(ca)
		return fail("ca-" + stage)
	}
	root, err := a.recoveryValue(ctx, "recovery/root-password")
	if err != nil {
		clear(ca)
		return fail("root-recovery")
	}
	rootPassword, err := host.DatabasePasswordFromBytes(root)
	clear(root)
	if err != nil {
		clear(ca)
		return fail("root-password")
	}
	id := hostmongo.Identity{ReplicaSet: s.claim.record.Request.ReplicaSet, MemberDNS: s.claim.record.Request.MemberDNS}
	for _, p := range desired.Profiles() {
		result, stage := a.grantProfile(ctx, client, id, ca, rootPassword, p)
		receipt.Profiles = append(receipt.Profiles, result)
		if stage != "" {
			clear(ca)
			receipt.FailedStage = "profile-" + stage
			_ = a.recordAcknowledgement("host.access.failed.json", receipt)
			return fail("profile-" + stage)
		}
	}
	clear(ca)
	if stage := a.checkStage(ctx); stage != "" {
		return fail("final-check-" + stage)
	}
	receipt.Complete = true
	if stage := a.record(ctx, "host.access.result.json", receipt); stage != "" {
		return fail("result-record-" + stage)
	}
	return receipt, nil
}

// grantProfile returns the profile receipt and the refusing stage, or "".
func (a *accessAuthority) grantProfile(ctx context.Context, client *http.Client, id hostmongo.Identity, ca []byte, root host.Secret, p host.AccessProfile) (AccessProfileReceipt, string) {
	result := AccessProfileReceipt{Profile: p.Name, User: p.User}
	password, err := host.NewDatabasePassword()
	if err != nil {
		return result, "password"
	}
	uri, err := host.ApplicationURI(p, password, a.state.privateIP.String(), a.access.ReplicaSet())
	if err != nil {
		return result, "uri"
	}
	value := uri.CopyBytes()
	var stage string
	result.Secret, stage = a.write(ctx, client, "app-"+p.Name, p.Secret, value)
	clear(value)
	if stage != "" {
		return result, "secret-" + stage
	}
	user := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: p.Databases, OperationID: a.state.claim.record.Request.OperationID}
	if stage := a.checkStage(ctx); stage != "" {
		return result, "user-check-" + stage
	}
	if stage := a.record(ctx, "host.access.user-"+p.Name+".intent.json", struct {
		Schema, User, Role string
		Databases          []string
	}{"HostAccessUserIntentV1", p.User, p.Role, p.Databases}); stage != "" {
		return result, "user-intent-" + stage
	}
	result.Identity, err = hostmongo.CreateApplicationUser(ctx, id, ca, root, user, password)
	if err != nil {
		return result, "user-create-" + hostmongo.ApplicationAccessStage(err)
	}
	result.Created = true
	result.Proof, err = hostmongo.ProveApplicationAccess(ctx, id, ca, a.state.privateIP.String(), user, password)
	recordErr := a.recordAcknowledgement("host.access.user-"+p.Name+".result.json", result)
	switch {
	case err != nil:
		return result, accessContextStage(ctx, "user-proof")
	case recordErr != nil:
		return result, "user-ack"
	}
	standbyPassword, err := host.NewDatabasePassword()
	if err != nil {
		return result, "standby-password"
	}
	standby := user
	standby.Name = p.StandbyUser
	secretBytes := standbyPassword.CopyBytes()
	credentialSHA := sha256.Sum256(secretBytes)
	clear(secretBytes)
	intent := struct {
		Schema, User, State, CredentialSHA256 string
	}{"HostAccessStandbyIntentV1", standby.Name, "authorizationLocked", hex.EncodeToString(credentialSHA[:])}
	if stage := a.record(ctx, "host.access.standby-"+p.Name+".intent.json", intent); stage != "" {
		return result, "standby-intent-" + stage
	}
	if stage := a.checkStage(ctx); stage != "" {
		return result, "standby-check-" + stage
	}
	result.Standby, err = hostmongo.CreateApplicationStandbyUser(ctx, id, ca, root, standby, standbyPassword)
	recordErr = a.recordAcknowledgement("host.access.standby-"+p.Name+".result.json", result.Standby)
	switch {
	case err != nil:
		return result, "standby-create-" + hostmongo.ApplicationAccessStage(err)
	case recordErr != nil:
		return result, "standby-ack"
	}
	if stage := a.checkStage(ctx); stage != "" {
		return result, "standby-final-check-" + stage
	}
	return result, ""
}
