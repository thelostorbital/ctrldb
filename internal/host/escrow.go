// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

// EscrowSecret identifies one host-only value and its explicit remote parent.
// It never contains a value, payload digest or a permission to read versions.
type EscrowSecret struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	HostFile string `json:"hostFile"`
}

// TrustedProjectReader is an explicitly accepted project-level payload reader.
// It never causes CtrlDB to grant access; the provider observation must match
// every role/member pair exactly before treating inherited grants as covered.
type TrustedProjectReader struct {
	Role   string `json:"role"`
	Member string `json:"member"`
}

var trustedProjectReaderMember = regexp.MustCompile(`^(user|serviceAccount):[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9][a-z0-9.-]{0,250}\.[a-z]{2,63}$`)

type escrowWire struct {
	Schema                string                 `json:"schema"`
	ManifestSHA256        string                 `json:"manifestSHA256"`
	Project               string                 `json:"project"`
	WriterServiceAccount  string                 `json:"writerServiceAccount"`
	RoleID                string                 `json:"roleId"`
	Permissions           []string               `json:"permissions"`
	ReplicationRegions    []string               `json:"replicationRegions"`
	Labels                map[string]string      `json:"labels"`
	Secrets               []EscrowSecret         `json:"secrets"`
	GrantScope            string                 `json:"grantScope"`
	StandingReaders       []string               `json:"standingReaders"`
	TrustedProjectReaders []TrustedProjectReader `json:"trustedProjectReaders,omitempty"`
}

// EscrowConfiguration is immutable review data. Creation, IAM verification,
// exposure approval, host custody and a continuous lock remain separate gates.
type EscrowConfiguration struct {
	data                              []byte
	digest                            string
	roleID                            string
	secrets                           []EscrowSecret
	regions                           []string
	trustedProjectReaders             []TrustedProjectReader
	manifestRevision, project, writer string
}

func (c EscrowConfiguration) JSON() []byte                 { return bytes.Clone(c.data) }
func (c EscrowConfiguration) SHA256() string               { return c.digest }
func (c EscrowConfiguration) ManifestRevision() string     { return c.manifestRevision }
func (c EscrowConfiguration) Project() string              { return c.project }
func (c EscrowConfiguration) WriterServiceAccount() string { return c.writer }
func (c EscrowConfiguration) RoleID() string               { return c.roleID }
func (c EscrowConfiguration) ReplicationRegions() []string {
	return append([]string(nil), c.regions...)
}
func (c EscrowConfiguration) Secrets() []EscrowSecret {
	return append([]EscrowSecret(nil), c.secrets...)
}
func (c EscrowConfiguration) TrustedProjectReaders() []TrustedProjectReader {
	return append([]TrustedProjectReader(nil), c.trustedProjectReaders...)
}

// RenderProvisionedEscrow derives exactly the four recovery sinks from the
// validated manifest. Never silently repair a prefix or enable disabled escrow.
// A disposable test-isolation harness has no escrow permission, even if
// enabled in its input. A disposable deployment applied by its operator (no
// testIsolation) is a full rehearsal and escrows like any other deployment.
func RenderProvisionedEscrow(c config.ProvisioningConfiguration) (EscrowConfiguration, error) {
	invalid := errors.New("unsupported host escrow configuration")
	if c.Revision() == "" {
		return EscrowConfiguration{}, invalid
	}
	var manifest struct {
		Spec struct {
			TestIsolation json.RawMessage `json:"testIsolation"`
			Host          struct {
				Escrow struct {
					Enabled               bool                   `json:"enabled"`
					Prefix                string                 `json:"secretPrefix"`
					Regions               []string               `json:"replicationRegions"`
					TrustedProjectReaders []TrustedProjectReader `json:"trustedProjectReaders"`
				} `json:"secretsEscrow"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil || (c.Manifest().Identity().Metadata.Class == domain.EnvironmentDisposable && len(manifest.Spec.TestIsolation) != 0) {
		return EscrowConfiguration{}, invalid
	}
	e := manifest.Spec.Host.Escrow
	if !e.Enabled || e.Prefix != "ctrldb-"+c.Environment()+"-escrow-" || len(e.Regions) == 0 {
		return EscrowConfiguration{}, invalid
	}
	// IAM role IDs forbid hyphens; manifest environment names forbid underscores,
	// so this conversion is injective within the accepted environment grammar.
	role := "ctrldbEscrowWriter_" + strings.ReplaceAll(c.Environment(), "-", "_")
	if len(role) > 64 {
		return EscrowConfiguration{}, invalid
	}
	regions := append([]string(nil), e.Regions...)
	sort.Strings(regions)
	trusted := append([]TrustedProjectReader(nil), e.TrustedProjectReaders...)
	if len(trusted) > 16 {
		return EscrowConfiguration{}, invalid
	}
	sort.Slice(trusted, func(i, j int) bool {
		if trusted[i].Role != trusted[j].Role {
			return trusted[i].Role < trusted[j].Role
		}
		return trusted[i].Member < trusted[j].Member
	})
	for i, reader := range trusted {
		if (reader.Role != "roles/owner" && reader.Role != "roles/secretmanager.secretAccessor") || !trustedProjectReaderMember.MatchString(reader.Member) || (i > 0 && reader == trusted[i-1]) {
			return EscrowConfiguration{}, invalid
		}
	}
	secrets := []EscrowSecret{}
	for _, pair := range [][2]string{{"root", "root-password"}, {"pbm", "pbm-password"}, {"keyfile", "mongod-keyfile"}, {"cakey", "ca.key"}} {
		name := e.Prefix + pair[0]
		if len(name) > 255 {
			return EscrowConfiguration{}, invalid
		}
		secrets = append(secrets, EscrowSecret{Key: pair[0], Name: "projects/" + c.Project() + "/secrets/" + name, HostFile: "recovery/" + pair[1]})
	}
	schema := "HostEscrowConfigurationV1"
	if len(trusted) > 0 {
		schema = "HostEscrowConfigurationV2"
	}
	wire := escrowWire{Schema: schema, ManifestSHA256: c.Revision(), Project: c.Project(), WriterServiceAccount: c.HostServiceAccount(), RoleID: role, Permissions: []string{"secretmanager.versions.add"}, ReplicationRegions: regions, Labels: map[string]string{"managed-by": "ctrldb", "environment": c.Environment(), "purpose": "escrow"}, Secrets: secrets, GrantScope: "each-secret", StandingReaders: []string{}, TrustedProjectReaders: trusted}
	data, err := json.Marshal(wire)
	if err != nil {
		return EscrowConfiguration{}, invalid
	}
	sum := sha256.Sum256(data)
	return EscrowConfiguration{data: data, digest: hex.EncodeToString(sum[:]), roleID: role, secrets: secrets, regions: regions, trustedProjectReaders: trusted, manifestRevision: c.Revision(), project: c.Project(), writer: c.HostServiceAccount()}, nil
}
