// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
)

var (
	accessProfileName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}[a-z0-9]$`)
	accessDatabase    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
	accessAccountID   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// AccessProfile is one application's private database access: a scoped
// SCRAM user, the secret that alone holds its connection URI, and the exact
// service accounts allowed to read that secret. It never contains a password.
type AccessProfile struct {
	Name        string   `json:"name"`
	User        string   `json:"user"`
	StandbyUser string   `json:"standbyUser"`
	Role        string   `json:"role"`
	Databases   []string `json:"databases"`
	Secret      string   `json:"secret"`
	Readers     []string `json:"readers"`
}

type accessWire struct {
	Schema               string            `json:"schema"`
	ManifestSHA256       string            `json:"manifestSHA256"`
	Project              string            `json:"project"`
	WriterServiceAccount string            `json:"writerServiceAccount"`
	RoleID               string            `json:"roleId"`
	ReplicationRegions   []string          `json:"replicationRegions"`
	Labels               map[string]string `json:"labels"`
	ReplicaSet           string            `json:"replicaSet"`
	Profiles             []AccessProfile   `json:"profiles"`
	CASecret             string            `json:"caSecret"`
	CAReaders            []string          `json:"caReaders"`
}

// AccessConfiguration is immutable review data derived only from the
// approved manifest. Creating secrets and IAM, issuing users and proving a
// connection remain separate controller- and host-side gates.
type AccessConfiguration struct {
	data     []byte
	digest   string
	wire     accessWire
	manifest string
}

func (c AccessConfiguration) JSON() []byte             { return bytes.Clone(c.data) }
func (c AccessConfiguration) SHA256() string           { return c.digest }
func (c AccessConfiguration) ManifestRevision() string { return c.manifest }
func (c AccessConfiguration) Project() string          { return c.wire.Project }
func (c AccessConfiguration) Writer() string           { return c.wire.WriterServiceAccount }
func (c AccessConfiguration) RoleID() string           { return c.wire.RoleID }
func (c AccessConfiguration) ReplicaSet() string       { return c.wire.ReplicaSet }
func (c AccessConfiguration) CASecret() string         { return c.wire.CASecret }
func (c AccessConfiguration) CAReaders() []string      { return slices.Clone(c.wire.CAReaders) }
func (c AccessConfiguration) ReplicationRegions() []string {
	return slices.Clone(c.wire.ReplicationRegions)
}
func (c AccessConfiguration) Labels() map[string]string {
	out := map[string]string{}
	for k, v := range c.wire.Labels {
		out[k] = v
	}
	return out
}
func (c AccessConfiguration) Profiles() []AccessProfile {
	out := make([]AccessProfile, len(c.wire.Profiles))
	for i, p := range c.wire.Profiles {
		p.Databases, p.Readers = slices.Clone(p.Databases), slices.Clone(p.Readers)
		out[i] = p
	}
	return out
}

// RenderProvisionedAccess maps each declared vpc-app profile to an active
// user, an authorization-locked standby, and one URI secret. Profiles must name same-project service accounts, scoped
// non-system databases and read or readWrite only; anything else is refused
// rather than narrowed. Secrets reuse the escrow residency and writer role,
// which grants only secretmanager.versions.add.
func RenderProvisionedAccess(c config.ProvisioningConfiguration) (AccessConfiguration, error) {
	invalid := errors.New("unsupported application access configuration")
	escrow, err := RenderProvisionedEscrow(c)
	if err != nil {
		return AccessConfiguration{}, invalid
	}
	var manifest struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
			Access struct {
				Profiles []struct {
					Name      string   `json:"name"`
					Kind      string   `json:"kind"`
					Role      string   `json:"role"`
					Databases []string `json:"databases"`
					Sources   []struct {
						Kind  string `json:"kind"`
						Value string `json:"value"`
					} `json:"sources"`
					SourceCIDRs []string `json:"sourceCidrs"`
				} `json:"profiles"`
			} `json:"access"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil || !replicaName.MatchString(manifest.Spec.MongoDB.ReplicaSet) || len(manifest.Spec.Access.Profiles) == 0 || len(manifest.Spec.Access.Profiles) > 8 {
		return AccessConfiguration{}, invalid
	}
	suffix := "@" + c.Project() + ".iam.gserviceaccount.com"
	prefix := "projects/" + c.Project() + "/secrets/ctrldb-" + c.Environment() + "-"
	wire := accessWire{Schema: "HostAccessConfigurationV2", ManifestSHA256: c.Revision(), Project: c.Project(), WriterServiceAccount: c.HostServiceAccount(), RoleID: escrow.RoleID(), ReplicationRegions: escrow.ReplicationRegions(),
		Labels: map[string]string{"managed-by": "ctrldb", "environment": c.Environment(), "purpose": "application"}, ReplicaSet: manifest.Spec.MongoDB.ReplicaSet, CASecret: prefix + "mongodb-ca", CAReaders: []string{}}
	names := map[string]bool{}
	for _, p := range manifest.Spec.Access.Profiles {
		if p.Kind != "vpc-app" || !accessProfileName.MatchString(p.Name) || names[p.Name] || (p.Role != "read" && p.Role != "readWrite") || len(p.Databases) == 0 || len(p.Databases) > 16 || len(p.SourceCIDRs) != 0 || len(p.Sources) == 0 || len(p.Sources) > 8 {
			return AccessConfiguration{}, invalid
		}
		names[p.Name] = true
		databases := slices.Clone(p.Databases)
		sort.Strings(databases)
		for i, d := range databases {
			if !accessDatabase.MatchString(d) || d == "admin" || d == "config" || d == "local" || (i > 0 && d == databases[i-1]) {
				return AccessConfiguration{}, invalid
			}
		}
		readers := []string{}
		for _, s := range p.Sources {
			id, ok := strings.CutSuffix(s.Value, suffix)
			if s.Kind != "service-account" || !ok || !accessAccountID.MatchString(id) || s.Value == c.HostServiceAccount() {
				return AccessConfiguration{}, invalid
			}
			member := "serviceAccount:" + s.Value
			if slices.Contains(readers, member) {
				return AccessConfiguration{}, invalid
			}
			readers = append(readers, member)
			if !slices.Contains(wire.CAReaders, member) {
				wire.CAReaders = append(wire.CAReaders, member)
			}
		}
		sort.Strings(readers)
		wire.Profiles = append(wire.Profiles, AccessProfile{Name: p.Name, User: p.Name + "-a", StandbyUser: p.Name + "-b", Role: p.Role, Databases: databases, Secret: prefix + "app-" + p.Name, Readers: readers})
	}
	sort.Slice(wire.Profiles, func(i, j int) bool { return wire.Profiles[i].Name < wire.Profiles[j].Name })
	sort.Strings(wire.CAReaders)
	data, err := json.Marshal(wire)
	if err != nil {
		return AccessConfiguration{}, invalid
	}
	sum := sha256.Sum256(data)
	return AccessConfiguration{data: data, digest: hex.EncodeToString(sum[:]), wire: wire, manifest: c.Revision()}, nil
}

// DatabasePasswordFromBytes wraps a stored host password produced by
// NewDatabasePassword. Anything else, including a trailing newline, is
// refused; errors never echo the input.
func DatabasePasswordFromBytes(raw []byte) (Secret, error) {
	if len(raw) != 43 {
		return Secret{}, errors.New("stored database password rejected")
	}
	for _, b := range raw {
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return Secret{}, errors.New("stored database password rejected")
		}
	}
	return newSecret(raw), nil
}

// ApplicationURI renders the only accepted connection string for a profile:
// TLS with hostname verification against the private address, SCRAM-SHA-256
// against admin, the replica set name and the profile's first database. User
// selects either of the profile's two slots; it cannot name another profile.
func ApplicationURI(p AccessProfile, password Secret, address, replicaSet string) (Secret, error) {
	value := password.CopyBytes()
	defer clear(value)
	ip, ipErr := netip.ParseAddr(address)
	if ipErr != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != address || len(value) != 43 || !replicaName.MatchString(replicaSet) || !accessProfileName.MatchString(p.Name) || (p.User != p.Name+"-a" && p.User != p.Name+"-b") || len(p.Databases) == 0 {
		return Secret{}, errors.New("invalid application URI input")
	}
	for _, database := range p.Databases {
		if !accessDatabase.MatchString(database) || database == "admin" || database == "config" || database == "local" {
			return Secret{}, errors.New("invalid application URI input")
		}
	}
	for _, b := range value {
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return Secret{}, errors.New("invalid application password encoding")
		}
	}
	uri := make([]byte, 0, 256)
	uri = append(uri, "mongodb://"+p.User+":"...)
	uri = append(uri, value...)
	uri = append(uri, "@"+address+":27017/"+p.Databases[0]+"?tls=true&authSource=admin&authMechanism=SCRAM-SHA-256&replicaSet="+replicaSet...)
	defer clear(uri)
	return newSecret(uri), nil
}
