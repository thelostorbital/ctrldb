// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestBootstrapHostKeyRequiresOneCanonicalScopedAnnouncement(t *testing.T) {
	host := signer(t).PublicKey()
	nonce := strings.Repeat("a", 64)
	wire := bootKeyRecord{"BootstrapHostKeyV1", "1234567890123456789", nonce, string(ssh.MarshalAuthorizedKey(host))}
	encode := func(w bootKeyRecord) []byte {
		b, err := json.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	raw := encode(wire)
	key, err := ParseBootstrapHostKey(raw, wire.InstanceID, nonce)
	if err != nil || !bytes.Equal(key.Marshal(), host.Marshal()) {
		t.Fatal("valid public host key refused", err)
	}
	// Each boot repeats the same line.
	if key, err := ParseBootstrapHostKey(bytes.Repeat(raw, 3), wire.InstanceID, nonce); err != nil || !bytes.Equal(key.Marshal(), host.Marshal()) {
		t.Fatal("repeated announcement refused", err)
	}
	for _, mode := range []string{"foreign instance", "foreign nonce", "schema", "comment", "options", "second key", "certificate", "duplicate", "unknown", "case", "prefixed", "two keys", "partial repeat", "truncated", "extra newline", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			w := wire
			switch mode {
			case "foreign instance":
				w.InstanceID = "1234567890123456790"
			case "foreign nonce":
				w.Nonce = strings.Repeat("b", 64)
			case "schema":
				w.Schema = "Unknown"
			case "comment":
				w.PublicKey = strings.TrimSpace(w.PublicKey) + " comment\n"
			case "options":
				w.PublicKey = "restrict " + w.PublicKey
			case "second key":
				w.PublicKey += w.PublicKey
			case "certificate":
				w.PublicKey = "ssh-ed25519-cert-v01@openssh.com invalid\n"
			}
			b := encode(w)
			switch mode {
			case "duplicate":
				b = []byte(strings.Replace(string(b), `"schema":`, `"schema":"BootstrapHostKeyV1","schema":`, 1))
			case "unknown":
				b = []byte(strings.Replace(string(b), `"schema":`, `"extra":true,"schema":`, 1))
			case "case":
				b = []byte(strings.Replace(string(b), `"schema":`, `"Schema":`, 1))
			case "prefixed":
				b = append([]byte("untrusted boot log\n"), b...)
			case "two keys":
				other := wire
				other.PublicKey = string(ssh.MarshalAuthorizedKey(signer(t).PublicKey()))
				b = append(b, encode(other)...)
			case "partial repeat":
				b = append(b, b[:len(b)/2]...)
			case "truncated":
				b = b[:len(b)-1]
			case "extra newline":
				b = append(b, '\n')
			case "oversized":
				b = bytes.Repeat(b, MaxBootAnnouncementBytes/len(b)+1)
			}
			if k, e := ParseBootstrapHostKey(b, wire.InstanceID, nonce); e == nil || k != nil {
				t.Fatal("ambiguous key admitted")
			}
		})
	}
	for _, id := range []string{"", "0", "01", "-1", "18446744073709551616", "instance-name"} {
		if _, err := ParseBootstrapHostKey(raw, id, nonce); err == nil {
			t.Fatal("noncanonical incarnation admitted")
		}
	}
	for _, n := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		if _, err := ParseBootstrapHostKey(raw, wire.InstanceID, n); err == nil {
			t.Fatal("invalid nonce admitted")
		}
	}
}
