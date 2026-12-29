// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
)

// NewPBMAgentConfig renders the private local-agent configuration, not PBM's
// cluster-wide backup/storage policy. Deliver it only to the protected file
// mounted at /etc/pbm/agent.yaml. It must never enter argv, env, or a journal.
// The supported single-member topology connects directly over loopback so the
// PBM account's loopback restriction remains effective after discovery.
func NewPBMAgentConfig(replicaSet string, password Secret) (Secret, error) {
	if !replicaName.MatchString(replicaSet) {
		return Secret{}, errors.New("invalid PBM replica identity")
	}
	value := password.CopyBytes()
	defer clear(value)
	if len(value) != 43 {
		return Secret{}, errors.New("invalid PBM credential")
	}
	for _, b := range value {
		validByte := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
		if !validByte {
			return Secret{}, errors.New("invalid PBM credential")
		}
	}
	query := url.Values{
		"authSource": {"admin"}, "authMechanism": {"SCRAM-SHA-256"},
		"replicaSet": {replicaSet}, "directConnection": {"true"},
		"tls": {"true"}, "tlsCAFile": {"/etc/mongodb/tls/ca.pem"},
		"serverSelectionTimeoutMS": {"5000"},
	}
	// connectTimeoutMS stays out: PBM's logical restore hands this URI to
	// mongorestore, which refuses a URI connect timeout that differs from its
	// own dial-timeout option (attempt 150: "Cannot specify different
	// connectTimeout in connection URI and command-line option").
	// The path names no database: PBM's logical restore restores only the
	// database named in the agent URI (Percona PBM-1254). With "/admin",
	// attempts 153 and 155 restored admin alone and silently skipped every
	// other database, including ctrldb_canary; authSource stays admin.
	uri := url.URL{Scheme: "mongodb", Host: "127.0.0.1:27017", Path: "/", User: url.UserPassword("pbmUser", string(value)), RawQuery: query.Encode()}
	config := struct {
		URI    string `json:"mongodb-uri"`
		Backup struct {
			Parallel int `json:"dump-parallel-collections"`
		} `json:"backup"`
		Log struct {
			Path  string `json:"path"`
			Level string `json:"level"`
			JSON  bool   `json:"json"`
		} `json:"log"`
	}{}
	config.URI = uri.String()
	config.Backup.Parallel = 1
	config.Log.Path, config.Log.Level, config.Log.JSON = "/dev/stderr", "I", true
	data, err := json.Marshal(config) // JSON is accepted by the YAML config reader.
	if err != nil {
		return Secret{}, errors.New("PBM configuration encoding failed")
	}
	defer clear(data)
	return newSecret(data), nil
}

// PBMCredentialFromAgentConfig reads only a canonical configuration produced by
// NewPBMAgentConfig for this exact replica set. The caller must first verify
// file ownership, identity and the signed digest. Parsing alone establishes no
// authority to read a file or connect to a database. Errors never echo input.
func PBMCredentialFromAgentConfig(raw []byte, replicaSet string) (Secret, error) {
	fail := func() (Secret, error) { return Secret{}, errors.New("installed PBM credential configuration rejected") }
	if len(raw) == 0 || len(raw) > 4096 || !replicaName.MatchString(replicaSet) {
		return fail()
	}
	var wire struct {
		URI string `json:"mongodb-uri"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return fail()
	}
	uri, err := url.Parse(wire.URI)
	if err != nil || uri.User == nil {
		return fail()
	}
	value, ok := uri.User.Password()
	if !ok || len(value) != 43 {
		return fail()
	}
	secret := newSecret([]byte(value))
	expected, err := NewPBMAgentConfig(replicaSet, secret)
	if err != nil {
		return fail()
	}
	canonical := expected.CopyBytes()
	defer clear(canonical)
	if !bytes.Equal(raw, canonical) {
		return fail()
	}
	return secret, nil
}
