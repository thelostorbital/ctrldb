// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestPBMAgentConfigKeepsCredentialPrivateAndConnectionLocal(t *testing.T) {
	password := strings.Repeat("a", 41) + "_-"
	secret, err := NewPBMAgentConfig("rs_example", newSecret([]byte(password)))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%p"} {
		if strings.Contains(fmt.Sprintf(verb, secret), password) {
			t.Fatal("credential leaked through formatting")
		}
	}
	if _, err := json.Marshal(secret); err == nil {
		t.Fatal("private configuration serialized")
	}
	if _, err := secret.MarshalText(); err == nil {
		t.Fatal("private configuration serialized as text")
	}
	data := secret.CopyBytes()
	defer clear(data)
	var config struct {
		URI    string `json:"mongodb-uri"`
		Backup struct {
			Parallel int `json:"dump-parallel-collections"`
		} `json:"backup"`
		Log struct {
			Path  string `json:"path"`
			Level string `json:"level"`
			JSON  bool   `json:"json"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal("invalid private configuration")
	}
	u, err := url.Parse(config.URI)
	if err != nil {
		t.Fatal("invalid private URI")
	}
	gotPassword, present := u.User.Password()
	if !present || gotPassword != password || u.User.Username() != "pbmUser" || u.Host != "127.0.0.1:27017" || u.Scheme != "mongodb" || u.Path != "/admin" {
		t.Fatal("wrong credential or endpoint")
	}
	q := u.Query()
	if len(q) != 8 || q.Get("authSource") != "admin" || q.Get("authMechanism") != "SCRAM-SHA-256" || q.Get("replicaSet") != "rs_example" || q.Get("directConnection") != "true" || q.Get("tls") != "true" || q.Get("tlsCAFile") != "/etc/mongodb/tls/ca.pem" || q.Get("connectTimeoutMS") != "5000" || q.Get("serverSelectionTimeoutMS") != "5000" {
		t.Fatal("unsafe connection policy")
	}
	if config.Backup.Parallel != 1 || config.Log.Path != "/dev/stderr" || config.Log.Level != "I" || !config.Log.JSON {
		t.Fatal("unexpected agent resource or logging policy")
	}
	clear(data)
	if bytes.Equal(data, secret.CopyBytes()) {
		t.Fatal("caller can overwrite protected configuration")
	}
}

func TestPBMAgentConfigRejectsCredentialAndIdentityInjection(t *testing.T) {
	valid := strings.Repeat("a", 43)
	for _, name := range []string{"", "rs&tls=false", "rs/name", "rs\nother: value", strings.Repeat("a", 65)} {
		if result, err := NewPBMAgentConfig(name, newSecret([]byte(valid))); err == nil || len(result.CopyBytes()) != 0 {
			t.Fatal("invalid replica accepted")
		}
	}
	for _, value := range []string{"", strings.Repeat("a", 42), strings.Repeat("a", 44), strings.Repeat("a", 42) + "@", strings.Repeat("a", 42) + "\n", strings.Repeat("a", 42) + "\x00"} {
		result, err := NewPBMAgentConfig("rs_example", newSecret([]byte(value)))
		if err == nil || len(result.CopyBytes()) != 0 {
			t.Fatal("invalid credential accepted")
		}
		if value != "" && strings.Contains(err.Error(), value) {
			t.Fatal("credential leaked through error")
		}
	}
	if _, err := NewPBMAgentConfig("rs_example", Secret{}); err == nil {
		t.Fatal("absent credential accepted")
	}
}
