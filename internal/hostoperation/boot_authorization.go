// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

var errBootAuthorization = errors.New("host boot authorization missing, invalid or mismatched")

// BootConfiguration pins a normal-operation configuration, not an instruction
// to resume installation. File hashes are sensitive-adjacent and belong only in
// protected host/control records. They never contain credential values.
type BootConfiguration struct {
	Control        hostlock.Target      `json:"control"`
	PrivateAddress string               `json:"privateAddress"`
	ReplicaSet     string               `json:"replicaSet"`
	MemberDNS      string               `json:"memberDNS"`
	Resources      BootResourceIdentity `json:"resources"`
	StackDirectory string               `json:"stackDirectory"`
	DataMount      string               `json:"dataMount"`
	FilesystemUUID string               `json:"filesystemUUID"`
	ManifestSHA256 string               `json:"manifestSHA256"`
	BundleSHA256   string               `json:"bundleSHA256"`
	EngineSHA256   string               `json:"engineSHA256"`
	RuntimeSHA256  string               `json:"runtimeSHA256"`
	Files          []BootFileDigest     `json:"files"`
	// BackupSchedule renders the daily scheduled base backup timer.
	BackupSchedule hostsystemd.BackupSchedule `json:"backupSchedule"`
}
type BootFileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// BootAuthorization is a separately signed durable normal-operation grant.
// InstallBefore limits its initial activation, not the lifetime of an already
// activated database. The issuer must independently verify protection and
// completion evidence before signing. A signature alone is not evidence that
// activation completed, ownership was released, or the current host is safe.
type BootAuthorization struct {
	Schema           string            `json:"schema"`
	OperationID      string            `json:"operationId"`
	ClaimSHA256      string            `json:"claimSHA256"`
	Configuration    BootConfiguration `json:"configuration"`
	ProtectionSHA256 string            `json:"protectionSHA256"`
	CompletionSHA256 string            `json:"completionSHA256"`
	IssuedAt         time.Time         `json:"issuedAt"`
	InstallBefore    time.Time         `json:"installBefore"`
}

// SignedBootAuthorization authenticates configuration only. Before starting
// services, a boot guard must additionally verify a durable activation receipt,
// absence of outstanding operation/revocation fences, current resource identity,
// mounted volume, release/runtime, configuration files and TLS validity.
// The trusted key must come from independent authenticated enrollment, never
// from the authorization document or an unverified receipt beside it.
type SignedBootAuthorization struct {
	grant                    BootAuthorization
	key, document, signature []byte
}

func bootFilePaths() []string {
	return []string{"config/mongod.json", "engine/containerd.toml", "engine/daemon.json", "secrets/mongod-keyfile", "secrets/pbm-agent.yaml", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "tls/pbm/ca.pem"}
}
func (b BootConfiguration) valid() bool {
	address, err := netip.ParseAddr(b.PrivateAddress)
	if err != nil || !address.Is4() || !address.IsPrivate() || address.String() != b.PrivateAddress || !replicaPattern.MatchString(b.ReplicaSet) || len(b.MemberDNS) > 253 || !memberPattern.MatchString(b.MemberDNS) || !strings.ContainsAny(b.MemberDNS, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	if !b.Control.Valid() || b.Control.Project != b.Resources.Project || b.Control.ProjectNumber != b.Resources.ProjectNumber || !b.Resources.valid() || !b.BackupSchedule.Valid() || !hostvolume.ValidUUID(b.FilesystemUUID) || !hashPattern.MatchString(b.ManifestSHA256) || !hashPattern.MatchString(b.BundleSHA256) || b.RuntimeSHA256 != hostruntime.CatalogSHA256() {
		return false
	}
	layout, err := hostlayout.New(b.StackDirectory, b.DataMount)
	if err != nil {
		return false
	}
	engine, err := host.RenderEngine(layout)
	if err != nil || b.EngineSHA256 != engine.SHA256() {
		return false
	}
	stack, err := host.RenderStack(address, b.ReplicaSet, layout)
	if err != nil {
		return false
	}
	paths := bootFilePaths()
	if len(b.Files) != len(paths) {
		return false
	}
	for i, file := range b.Files {
		if file.Path != paths[i] || !hashPattern.MatchString(file.SHA256) {
			return false
		}
		// Engine configuration is derived from the signed layout and compiled
		// catalog; a signature cannot bless different daemon isolation settings.
		var expected []byte
		switch file.Path {
		case "config/mongod.json":
			expected = stack.MongodJSON()
		case "engine/containerd.toml":
			expected = engine.ContainerdTOML()
		case "engine/daemon.json":
			expected = engine.DaemonJSON()
		}
		if expected != nil {
			sum := sha256.Sum256(expected)
			if file.SHA256 != hex.EncodeToString(sum[:]) {
				return false
			}
		}
	}
	// Both containers must trust the same pinned CA.
	return b.Files[5].SHA256 == b.Files[7].SHA256
}
func (a BootAuthorization) valid(now time.Time) bool {
	if a.Configuration.Control.BucketCreatedAt.After(a.IssuedAt) {
		return false
	}
	return !now.IsZero() && a.Schema == "HostBootAuthorizationV1" && operationPattern.MatchString(a.OperationID) && hashPattern.MatchString(a.ClaimSHA256) && hashPattern.MatchString(a.ProtectionSHA256) && hashPattern.MatchString(a.CompletionSHA256) && a.Configuration.valid() && !a.IssuedAt.IsZero() && a.IssuedAt.Location() == time.UTC && a.InstallBefore.Location() == time.UTC && !now.Before(a.IssuedAt) && a.InstallBefore.After(a.IssuedAt) && !a.InstallBefore.After(a.IssuedAt.Add(30*time.Second))
}

func VerifyBootAuthorization(trustedKey, document, signature []byte, now time.Time) (*SignedBootAuthorization, error) {
	if len(trustedKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || len(document) == 0 || len(document) > 16<<10 || !ed25519.Verify(ed25519.PublicKey(trustedKey), document, signature) {
		return nil, errBootAuthorization
	}
	var grant BootAuthorization
	if json.Unmarshal(document, &grant) != nil {
		return nil, errBootAuthorization
	}
	canonical, err := json.Marshal(grant)
	if err != nil || !bytes.Equal(canonical, document) || !grant.valid(now) {
		return nil, errBootAuthorization
	}
	return &SignedBootAuthorization{grant, bytes.Clone(trustedKey), bytes.Clone(document), bytes.Clone(signature)}, nil
}

// InstallableAt is necessary but not sufficient for initial activation. The
// original live host/controller operation must still verify authority, all
// evidence and current state, persist intent and record verified completion.
// An expired initial activation window cannot be reopened after a reboot.
func (s *SignedBootAuthorization) InstallableAt(now time.Time) bool {
	if s == nil {
		return false
	}
	verified, err := VerifyBootAuthorization(s.key, s.document, s.signature, now)
	return err == nil && now.Before(verified.grant.InstallBefore)
}
func (s *SignedBootAuthorization) SHA256() string {
	if s == nil || len(s.document) == 0 {
		return ""
	}
	sum := sha256.Sum256(s.document)
	return hex.EncodeToString(sum[:])
}

// SessionKeySHA256 identifies the independently trusted enrollment key that
// verified this grant. It is a public-key pin, never signing capability.
func (s *SignedBootAuthorization) SessionKeySHA256() string {
	if s == nil || len(s.key) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(s.key)
	return hex.EncodeToString(sum[:])
}

func (s *SignedBootAuthorization) Configuration() BootConfiguration {
	if s == nil {
		return BootConfiguration{}
	}
	result := s.grant.Configuration
	result.Files = append([]BootFileDigest(nil), result.Files...)
	return result
}
