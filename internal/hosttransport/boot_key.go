// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"

	"golang.org/x/crypto/ssh"
)

var errBootKey = errors.New("bootstrap SSH host key is missing, ambiguous or outside the reviewed scope")

type bootKeyRecord struct {
	Schema     string `json:"schema"`
	InstanceID string `json:"instanceId"`
	Nonce      string `json:"nonce"`
	PublicKey  string `json:"publicKey"`
}

// ParseBootstrapHostKey parses the sole announcement on a dedicated bootstrap
// serial port. It does not establish its provenance. The caller must obtain the
// complete port contents through the authenticated provider API using the
// original VM numeric ID, verify the reviewed trusted first-boot producer and
// unchanged VM identity, and refuse truncated output or an already-used VM.
// A guest attribute, SSH handshake, or identity token alone is not that proof.
// The nonce is a public review binding, not a secret or root authentication.
func ParseBootstrapHostKey(contents []byte, instanceID, nonce string) (ssh.PublicKey, error) {
	id, err := strconv.ParseUint(instanceID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != instanceID || !digestPattern.MatchString(nonce) || len(contents) == 0 || len(contents) > 1024 {
		return nil, errBootKey
	}
	// Exactly one canonical record and one LF. Never search arbitrary logs for
	// a convincing-looking key or choose the first/last of several candidates.
	if contents[len(contents)-1] != '\n' {
		return nil, errBootKey
	}
	var record bootKeyRecord
	data := contents[:len(contents)-1]
	if json.Unmarshal(data, &record) != nil || record.Schema != "BootstrapHostKeyV1" || record.InstanceID != instanceID || record.Nonce != nonce {
		return nil, errBootKey
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(data, canonical) {
		return nil, errBootKey
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(record.PublicKey))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || comment != "" || len(options) != 0 || len(rest) != 0 || !bytes.Equal(ssh.MarshalAuthorizedKey(key), []byte(record.PublicKey)) {
		return nil, errBootKey
	}
	return key, nil
}
