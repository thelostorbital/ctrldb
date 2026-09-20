// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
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
		"connectTimeoutMS": {"5000"}, "serverSelectionTimeoutMS": {"5000"},
	}
	uri := url.URL{Scheme: "mongodb", Host: "127.0.0.1:27017", Path: "/admin", User: url.UserPassword("pbmUser", string(value)), RawQuery: query.Encode()}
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
