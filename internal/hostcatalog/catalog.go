// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostcatalog contains immutable, fixed MongoDB host scripts. Obtaining
// script bytes never authorizes execution; the host must verify its installed
// signed catalog, lock, operation claim, and current approval first.
package hostcatalog

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
)

//go:embed scripts/*.js
var scripts embed.FS

type Script struct {
	id   string
	data []byte
}

func Lookup(id string) (Script, error) {
	switch id {
	case "mdb-rs-init", "mdb-root-init", "mdb-pbm-init":
	default:
		return Script{}, errors.New("unsupported host script")
	}
	data, err := scripts.ReadFile("scripts/" + id + ".js")
	if err != nil {
		return Script{}, errors.New("host script unavailable")
	}
	return Script{id: id, data: data}, nil
}
func (s Script) ID() string     { return s.id }
func (s Script) Bytes() []byte  { return append([]byte(nil), s.data...) }
func (s Script) SHA256() string { sum := sha256.Sum256(s.data); return hex.EncodeToString(sum[:]) }

// SecretNames returns logical credential names, not environment variables.
// Fixed scripts read these only from private /run/secrets file mounts.
func (s Script) SecretNames() []string {
	switch s.id {
	case "mdb-root-init":
		return []string{"MDB_ROOT_PASSWORD"}
	case "mdb-pbm-init":
		return []string{"MDB_ROOT_PASSWORD", "MDB_PBM_PASSWORD"}
	default:
		return nil
	}
}
func (s Script) ParameterNames() []string {
	return []string{"MDB_REPLICA_SET", "MDB_MEMBER_DNS", "MDB_OPERATION_ID", "MDB_OPERATION_EXPIRES_AT"}
}
