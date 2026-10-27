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
}

// accessAuthority reuses the escrow record and revalidation discipline for a
// different signed configuration.
type accessAuthority struct {
	escrowAuthority
	access       host.AccessConfiguration
	accessPermit *SignedAccessProtection
}

func (a *accessAuthority) check(ctx context.Context) error {
	if a == nil || a.state == nil || a.state.claim == nil || ctx == nil || ctx.Err() != nil || !a.accessPermit.matches(a.state.claim, a.access, time.Now().UTC()) || a.state.pbm == nil || a.state.recovery == nil || a.state.pbm.Revalidate(ctx) != nil || a.state.recovery.Verify(ctx, time.Now().UTC()) != nil {
		return errAccess
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, time.Now().UTC()) != nil {
		return errAccess
	}
	return a.verifyRecordsLocked()
}

func (a *accessAuthority) record(ctx context.Context, name string, value any) error {
	if a.check(ctx) != nil {
		return errAccess
	}
	c := a.state.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.check(ctx, time.Now().UTC()) != nil || a.verifyRecordsLocked() != nil {
		return errAccess
	}
	return a.writeRecordLocked(name, value)
}

// write adds one version to a host-written secret: intent with the payload
// digest, one POST, then the acknowledgement.
func (a *accessAuthority) write(ctx context.Context, client *http.Client, key, parent string, value []byte) (EscrowVersionWrite, error) {
	token, err := readEscrowToken(ctx, a.state.claim.metadata, a.access.Writer(), a.accessPermit.permit.ProjectNumber)
	if err != nil {
		return EscrowVersionWrite{}, errAccess
	}
	sum := sha256.Sum256(value)
	digest := hex.EncodeToString(sum[:])
	at := time.Now().UTC()
	intent := struct {
		Schema      string    `json:"schema"`
		ClaimSHA256 string    `json:"claimSHA256"`
		Parent      string    `json:"parent"`
		SHA256      string    `json:"sha256"`
		StartedAt   time.Time `json:"startedAt"`
	}{"HostAccessVersionIntentV1", a.state.claim.Digest(), parent, digest, at}
	if a.record(ctx, "host.access."+key+".intent.json", intent) != nil || a.check(ctx) != nil {
		return EscrowVersionWrite{}, errAccess
	}
	version, err := addEscrowVersion(ctx, client, parent, a.accessPermit.permit.ProjectNumber, a.access.ReplicationRegions(), token, value, at)
	if err != nil {
		return EscrowVersionWrite{}, errAccess
	}
	version.Key, version.SHA256 = key, digest
	if a.recordAcknowledgement("host.access."+key+".result.json", version) != nil || a.check(ctx) != nil {
		return version, errAccess
	}
	return version, nil
}

// GrantAccess runs once, after escrow: it publishes the CA certificate, then
// for each profile writes the URI secret version before creating the user, so
// a created credential always has a recoverable record, and proves the
// credential through the private TLS endpoint. It then creates the explicitly
// named standby without roles or a published credential. Nothing is retried.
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
	receipt := AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: s.claim.Digest(), ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: permit.permit.ProtectionSHA256, StartedAt: time.Now().UTC(), Profiles: []AccessProfileReceipt{}}
	if a.record(ctx, "host.access.protection.json", json.RawMessage(permit.evidence)) != nil || a.record(ctx, "host.access.intent.json", receipt) != nil {
		return receipt, errAccess
	}
	client := escrowAPIClient()
	defer client.CloseIdleConnections()
	ca, err := a.recoveryValue(ctx, "recovery/ca.pem")
	if err != nil {
		return receipt, errAccess
	}
	receipt.CA, err = a.write(ctx, client, "ca", desired.CASecret(), ca)
	if err != nil {
		clear(ca)
		return receipt, errAccess
	}
	root, err := a.recoveryValue(ctx, "recovery/root-password")
	if err != nil {
		clear(ca)
		return receipt, errAccess
	}
	rootPassword, err := host.DatabasePasswordFromBytes(root)
	clear(root)
	if err != nil {
		clear(ca)
		return receipt, errAccess
	}
	id := hostmongo.Identity{ReplicaSet: s.claim.record.Request.ReplicaSet, MemberDNS: s.claim.record.Request.MemberDNS}
	for _, p := range desired.Profiles() {
		result, err := a.grantProfile(ctx, client, id, ca, rootPassword, p)
		receipt.Profiles = append(receipt.Profiles, result)
		if err != nil {
			clear(ca)
			_ = a.recordAcknowledgement("host.access.failed.json", receipt)
			return receipt, errAccess
		}
	}
	clear(ca)
	if a.check(ctx) != nil {
		return receipt, errAccess
	}
	receipt.Complete = true
	if a.record(ctx, "host.access.result.json", receipt) != nil {
		receipt.Complete = false
		return receipt, errAccess
	}
	return receipt, nil
}

func (a *accessAuthority) grantProfile(ctx context.Context, client *http.Client, id hostmongo.Identity, ca []byte, root host.Secret, p host.AccessProfile) (AccessProfileReceipt, error) {
	result := AccessProfileReceipt{Profile: p.Name, User: p.User}
	password, err := host.NewDatabasePassword()
	if err != nil {
		return result, errAccess
	}
	uri, err := host.ApplicationURI(p, password, a.state.privateIP.String(), a.access.ReplicaSet())
	if err != nil {
		return result, errAccess
	}
	value := uri.CopyBytes()
	result.Secret, err = a.write(ctx, client, "app-"+p.Name, p.Secret, value)
	clear(value)
	if err != nil {
		return result, errAccess
	}
	user := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: p.Databases, OperationID: a.state.claim.record.Request.OperationID}
	if a.check(ctx) != nil || a.record(ctx, "host.access.user-"+p.Name+".intent.json", struct {
		Schema, User, Role string
		Databases          []string
	}{"HostAccessUserIntentV1", p.User, p.Role, p.Databases}) != nil {
		return result, errAccess
	}
	result.Identity, err = hostmongo.CreateApplicationUser(ctx, id, ca, root, user, password)
	if err != nil {
		return result, errAccess
	}
	result.Created = true
	result.Proof, err = hostmongo.ProveApplicationAccess(ctx, id, ca, a.state.privateIP.String(), user, password)
	if recordErr := a.recordAcknowledgement("host.access.user-"+p.Name+".result.json", result); recordErr != nil || err != nil {
		return result, errAccess
	}
	standbyPassword, err := host.NewDatabasePassword()
	if err != nil {
		return result, errAccess
	}
	standby := user
	standby.Name = p.StandbyUser
	secretBytes := standbyPassword.CopyBytes()
	credentialSHA := sha256.Sum256(secretBytes)
	clear(secretBytes)
	intent := struct {
		Schema, User, State, CredentialSHA256 string
	}{"HostAccessStandbyIntentV1", standby.Name, "authorizationLocked", hex.EncodeToString(credentialSHA[:])}
	if a.record(ctx, "host.access.standby-"+p.Name+".intent.json", intent) != nil || a.check(ctx) != nil {
		return result, errAccess
	}
	result.Standby, err = hostmongo.CreateApplicationStandbyUser(ctx, id, ca, root, standby, standbyPassword)
	if recordErr := a.recordAcknowledgement("host.access.standby-"+p.Name+".result.json", result.Standby); recordErr != nil || err != nil || a.check(ctx) != nil {
		return result, errAccess
	}
	return result, nil
}
