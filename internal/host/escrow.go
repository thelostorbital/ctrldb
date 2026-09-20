// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

type escrowWire struct {
	Schema               string            `json:"schema"`
	ManifestSHA256       string            `json:"manifestSHA256"`
	Project              string            `json:"project"`
	WriterServiceAccount string            `json:"writerServiceAccount"`
	RoleID               string            `json:"roleId"`
	Permissions          []string          `json:"permissions"`
	ReplicationRegions   []string          `json:"replicationRegions"`
	Labels               map[string]string `json:"labels"`
	Secrets              []EscrowSecret    `json:"secrets"`
	GrantScope           string            `json:"grantScope"`
	StandingReaders      []string          `json:"standingReaders"`
}

// EscrowConfiguration is immutable review data. Creation, IAM verification,
// exposure approval, host custody and a continuous lock remain separate gates.
type EscrowConfiguration struct {
	data                              []byte
	digest                            string
	roleID                            string
	secrets                           []EscrowSecret
	regions                           []string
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

// RenderProvisionedEscrow derives exactly the four recovery sinks from the
// validated manifest. Never silently repair a prefix or enable disabled escrow.
// A disposable harness has no escrow permission, even if enabled in its input.
func RenderProvisionedEscrow(c config.ProvisioningConfiguration) (EscrowConfiguration, error) {
	invalid := errors.New("unsupported host escrow configuration")
	if c.Revision() == "" || c.Manifest().Identity().Metadata.Class == domain.EnvironmentDisposable {
		return EscrowConfiguration{}, invalid
	}
	var manifest struct {
		Spec struct {
			Host struct {
				Escrow struct {
					Enabled bool     `json:"enabled"`
					Prefix  string   `json:"secretPrefix"`
					Regions []string `json:"replicationRegions"`
				} `json:"secretsEscrow"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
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
	secrets := []EscrowSecret{}
	for _, pair := range [][2]string{{"root", "root-password"}, {"pbm", "pbm-password"}, {"keyfile", "mongod-keyfile"}, {"cakey", "ca.key"}} {
		name := e.Prefix + pair[0]
		if len(name) > 255 {
			return EscrowConfiguration{}, invalid
		}
		secrets = append(secrets, EscrowSecret{Key: pair[0], Name: "projects/" + c.Project() + "/secrets/" + name, HostFile: "recovery/" + pair[1]})
	}
	wire := escrowWire{Schema: "HostEscrowConfigurationV1", ManifestSHA256: c.Revision(), Project: c.Project(), WriterServiceAccount: c.HostServiceAccount(), RoleID: role, Permissions: []string{"secretmanager.versions.add"}, ReplicationRegions: regions, Labels: map[string]string{"managed-by": "ctrldb", "environment": c.Environment(), "purpose": "escrow"}, Secrets: secrets, GrantScope: "each-secret", StandingReaders: []string{}}
	data, err := json.Marshal(wire)
	if err != nil {
		return EscrowConfiguration{}, invalid
	}
	sum := sha256.Sum256(data)
	return EscrowConfiguration{data: data, digest: hex.EncodeToString(sum[:]), roleID: role, secrets: secrets, regions: regions, manifestRevision: c.Revision(), project: c.Project(), writer: c.HostServiceAccount()}, nil
}
