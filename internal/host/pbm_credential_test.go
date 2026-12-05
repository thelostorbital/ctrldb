// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package host

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestInstalledPBMCredentialRequiresExactRenderedConfiguration(t *testing.T) {
	password, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := NewPBMAgentConfig("example", password)
	if err != nil {
		t.Fatal(err)
	}
	original := rendered.CopyBytes()
	defer clear(original)
	for _, fault := range []string{"none", "foreign replica", "foreign destination", "username", "auth mechanism", "TLS disabled", "extra URI option", "duplicate field", "unknown field", "parallelism", "log destination", "whitespace", "trailing data", "missing password", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			raw := bytes.Clone(original)
			replica := "example"
			switch fault {
			case "foreign replica":
				replica = "other"
			case "foreign destination":
				raw = bytes.ReplaceAll(raw, []byte("127.0.0.1:27017"), []byte("other.example.internal:27017"))
			case "username":
				raw = bytes.ReplaceAll(raw, []byte("pbmUser"), []byte("root"))
			case "auth mechanism":
				raw = bytes.ReplaceAll(raw, []byte("SCRAM-SHA-256"), []byte("SCRAM-SHA-1"))
			case "TLS disabled":
				raw = bytes.ReplaceAll(raw, []byte("tls=true"), []byte("tls=false"))
			case "extra URI option":
				raw = bytes.ReplaceAll(raw, []byte("?authMechanism="), []byte("?tlsAllowInvalidCertificates=true&authMechanism="))
			case "duplicate field":
				raw = append([]byte(`{"backup":{"dump-parallel-collections":1},`), raw[1:]...)
			case "unknown field":
				raw = append([]byte(`{"unrecognized":true,`), raw[1:]...)
			case "parallelism":
				raw = bytes.ReplaceAll(raw, []byte(`"dump-parallel-collections":1`), []byte(`"dump-parallel-collections":2`))
			case "log destination":
				raw = bytes.ReplaceAll(raw, []byte("/dev/stderr"), []byte("/tmp/untrusted"))
			case "whitespace":
				raw = append(raw, '\n')
			case "trailing data":
				raw = append(raw, []byte(`{}`)...)
			case "missing password":
				raw = bytes.ReplaceAll(raw, password.CopyBytes(), []byte(""))
			case "oversize":
				raw = bytes.Repeat([]byte("x"), 4097)
			}
			got, err := PBMCredentialFromAgentConfig(raw, replica)
			if fault != "none" {
				if err == nil || len(got.CopyBytes()) != 0 || strings.Contains(err.Error(), string(password.CopyBytes())) {
					t.Fatal("unsafe installed config accepted or leaked")
				}
				return
			}
			if err != nil || !bytes.Equal(got.CopyBytes(), password.CopyBytes()) {
				t.Fatal("canonical credential could not be read", err)
			}
			raw[0] = '!'
			if !bytes.Equal(got.CopyBytes(), password.CopyBytes()) {
				t.Fatal("credential aliases source")
			}
			if _, err := json.Marshal(got); err == nil {
				t.Fatal("credential can enter a record")
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", got, got), string(password.CopyBytes())) {
				t.Fatal("credential exposed by formatting")
			}
		})
	}
}
