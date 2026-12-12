// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

var osloginServiceAccountID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

var errOSLoginCertificate = errors.New("OS Login certificate request failed; issuance may have occurred; do not retry automatically")

// credentialRefusal names the fixed local check that refused a credential
// issuance; it still matches errOSLoginCertificate.
func credentialRefusal(stage string) error {
	return refusalError{errOSLoginCertificate, stage}
}

// refusalError appends the fixed name of the check that refused to a sentinel
// error, which it still matches. A refusal caused by another named refusal
// carries both names ("outer > inner").
type refusalError struct {
	base  error
	stage string
}

func (e refusalError) Error() string { return fmt.Sprintf("%s (refused at %s)", e.base, e.stage) }
func (e refusalError) Unwrap() error { return e.base }

// refusalStage is stage, extended with the stage of a named refusal in cause.
func refusalStage(stage string, cause error) string {
	var inner refusalError
	if errors.As(cause, &inner) {
		return stage + " > " + inner.stage
	}
	var staged stagedError
	if errors.As(cause, &staged) {
		return stage + " > " + staged.stage
	}
	return stage
}

// stagedError carries the fixed name of the check that refused without
// changing the wrapped error's text, for errors whose text callers rely on.
type stagedError struct {
	err   error
	stage string
}

func (e stagedError) Error() string { return e.err.Error() }
func (e stagedError) Unwrap() error { return e.err }

// This private transport target is not an approval. Its caller must first hold
// continuous ownership, durably record the attempt, and revalidate the original
// VM incarnation, attached service account, credential and login permission.
// No ReadClient method or public adapter exposes the signing capability.
type osloginCertificateTarget struct {
	Account        string `json:"account"`
	Project        string `json:"project"`
	Region         string `json:"region"`
	Zone           string `json:"zone"`
	InstanceID     string `json:"instanceId"`
	ServiceAccount string `json:"serviceAccount"`
	PublicKey      string `json:"publicKey"`
}

func (v osloginCertificateTarget) valid() bool {
	if !iamHumanAccountPattern.MatchString(v.Account) || strings.HasSuffix(v.Account, ".gserviceaccount.com") || !runProjectPattern.MatchString(v.Project) || !runRegionPattern.MatchString(v.Region) || !runZonePattern.MatchString(v.Zone) || !strings.HasPrefix(v.Zone, v.Region+"-") || len(v.Zone) != len(v.Region)+2 {
		return false
	}
	id, err := strconv.ParseUint(v.InstanceID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != v.InstanceID {
		return false
	}
	// Phase 1 uses a same-project user-managed VM service account.
	local, suffix, ok := strings.Cut(v.ServiceAccount, "@")
	if !ok || !osloginServiceAccountID.MatchString(local) || suffix != v.Project+".iam.gserviceaccount.com" || len(v.PublicKey) > 256 {
		return false
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(v.PublicKey))
	return err == nil && key.Type() == ssh.KeyAlgoED25519 && comment == "" && len(options) == 0 && len(rest) == 0 && bytes.Equal(ssh.MarshalAuthorizedKey(key), []byte(v.PublicKey))
}

func parseOSLoginCertificate(raw []byte) ([]byte, error) {
	// A map checks exact field casing as well as duplicates (the shared strict
	// decoder rejects duplicates). No certificate or provider text enters errors.
	var fields map[string]json.RawMessage
	if len(raw) > 32<<10 || decodeVersionJSON(raw, &fields) != nil || len(fields) != 1 {
		return nil, errOSLoginCertificate
	}
	var certificate string
	if json.Unmarshal(fields["signedSshPublicKey"], &certificate) != nil || len(certificate) == 0 || len(certificate) > 16<<10 {
		return nil, errOSLoginCertificate
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(certificate))
	if _, ok := key.(*ssh.Certificate); err != nil || !ok || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errOSLoginCertificate
	}
	// The in-memory LoginKey.CertificateSigner subsequently verifies the CSR
	// key, principal, lifetime and signature before use by hosttransport.Open.
	return []byte(certificate), nil
}
