// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func certificateTarget(t *testing.T) (osloginCertificateTarget, *hosttransport.LoginKey, string) {
	t.Helper()
	key, err := hosttransport.NewLoginKey()
	if err != nil {
		t.Fatal(err)
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &ssh.Certificate{Key: public, CertType: ssh.UserCert, ValidPrincipals: []string{"example_operator"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(4 * time.Minute).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return osloginCertificateTarget{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", Zone: "us-central1-a", InstanceID: "1234567890123456789", ServiceAccount: "example-node@example-project.iam.gserviceaccount.com", PublicKey: string(key.PublicKey())}, key, string(ssh.MarshalAuthorizedKey(cert))
}

func TestOSLoginCertificateTargetRejectsExpandedScope(t *testing.T) {
	target, _, _ := certificateTarget(t)
	if !target.valid() {
		t.Fatal("valid target refused")
	}
	for name, change := range map[string]func(*osloginCertificateTarget){
		"account":         func(v *osloginCertificateTarget) { v.Account = "" },
		"service login":   func(v *osloginCertificateTarget) { v.Account = v.ServiceAccount },
		"zone":            func(v *osloginCertificateTarget) { v.Zone = "us-east1-b" },
		"global":          func(v *osloginCertificateTarget) { v.Region = "global" },
		"instance name":   func(v *osloginCertificateTarget) { v.InstanceID = "example-node" },
		"zero ID":         func(v *osloginCertificateTarget) { v.InstanceID = "0" },
		"noncanonical ID": func(v *osloginCertificateTarget) { v.InstanceID = "0123" },
		"overflow ID":     func(v *osloginCertificateTarget) { v.InstanceID = "18446744073709551616" },
		"foreign service": func(v *osloginCertificateTarget) {
			v.ServiceAccount = "example-node@foreign-project.iam.gserviceaccount.com"
		},
		"default service": func(v *osloginCertificateTarget) {
			v.ServiceAccount = "123456789012-compute@developer.gserviceaccount.com"
		},
		"key options": func(v *osloginCertificateTarget) { v.PublicKey = "restrict " + v.PublicKey },
		"extra key":   func(v *osloginCertificateTarget) { v.PublicKey += v.PublicKey },
		"key comment": func(v *osloginCertificateTarget) { v.PublicKey = strings.TrimSpace(v.PublicKey) + " comment\n" },
		"invalid key": func(v *osloginCertificateTarget) { v.PublicKey = "not a key" },
	} {
		t.Run(name, func(t *testing.T) {
			v := target
			change(&v)
			if v.valid() {
				t.Fatal("expanded target accepted")
			}
		})
	}
}

func TestOSLoginCertificateResponseStrictAndBoundToLoginKey(t *testing.T) {
	_, key, cert := certificateTarget(t)
	raw, _ := json.Marshal(map[string]string{"signedSshPublicKey": cert})
	parsed, err := parseOSLoginCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.CertificateSigner(parsed, "example_operator", time.Now()); err != nil {
		t.Fatal(err)
	}
	_, foreign, _ := certificateTarget(t)
	if _, err := foreign.CertificateSigner(parsed, "example_operator", time.Now()); err == nil {
		t.Fatal("foreign CSR accepted")
	}
	for _, data := range [][]byte{
		nil, []byte(`null`), []byte(`{}`), []byte(`{"signedSshPublicKey":null}`),
		[]byte(`{"SignedSshPublicKey":"value"}`), []byte(`{"signedSshPublicKey":"bad","signedSshPublicKey":"bad"}`),
		append(append([]byte(nil), raw...), raw...), []byte(strings.Repeat("x", 33000)),
	} {
		if _, err := parseOSLoginCertificate(data); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
	for _, value := range []string{string(key.PublicKey()), "restrict " + cert, cert + cert, "bad", strings.Repeat("x", 17000)} {
		data, _ := json.Marshal(map[string]string{"signedSshPublicKey": value})
		if _, err := parseOSLoginCertificate(data); err == nil {
			t.Fatal("non-certificate response accepted")
		}
	}
}
