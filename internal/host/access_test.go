// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// accessManifest enables the escrow residency the access secrets reuse.
func accessManifest(t *testing.T) map[string]any {
	t.Helper()
	m := stackManifest(t)
	m["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-staging-escrow-"
	return m
}

func TestAccessRendersScopedUsersAndSecretReaders(t *testing.T) {
	m := accessManifest(t)
	got, err := RenderProvisionedAccess(stackConfiguration(t, m))
	if err != nil {
		t.Fatal(err)
	}
	profiles := got.Profiles()
	if len(profiles) != 1 || got.SHA256() == "" || !strings.HasSuffix(got.CASecret(), "-mongodb-ca") || got.RoleID() == "" || len(got.ReplicationRegions()) == 0 {
		t.Fatal("incomplete access review", string(got.JSON()))
	}
	p := profiles[0]
	if p.User != p.Name+"-a" || p.StandbyUser != p.Name+"-b" || p.Role != "readWrite" || len(p.Readers) != 1 || !strings.HasPrefix(p.Readers[0], "serviceAccount:") || !strings.HasSuffix(p.Secret, "-app-"+p.Name) {
		t.Fatal("profile not scoped", p)
	}
	if strings.Join(got.CAReaders(), ",") != strings.Join(p.Readers, ",") {
		t.Fatal("CA readable beyond consumers")
	}
	p.Readers[0] = "changed"
	if got.Profiles()[0].Readers[0] == "changed" {
		t.Fatal("mutable review")
	}
}

func TestAccessRefusesBroadOrAmbiguousProfiles(t *testing.T) {
	edits := map[string]func(map[string]any){
		"system database": func(p map[string]any) { p["databases"] = []any{"admin"} },
		"cluster role":    func(p map[string]any) { p["role"] = "root" },
		"cidr source":     func(p map[string]any) { p["sourceCidrs"] = []any{"10.0.0.0/8"} },
		"foreign account": func(p map[string]any) {
			p["sources"] = []any{map[string]any{"kind": "service-account", "value": "app@other-project.iam.gserviceaccount.com"}}
		},
		"tag source": func(p map[string]any) { p["sources"] = []any{map[string]any{"kind": "tag", "value": "app"}} },
		"duplicate":  func(p map[string]any) { p["databases"] = []any{"a", "a"} },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			m := accessManifest(t)
			raw, _ := json.Marshal(m)
			var copied map[string]any
			_ = json.Unmarshal(raw, &copied)
			profile := copied["spec"].(map[string]any)["access"].(map[string]any)["profiles"].([]any)[0].(map[string]any)
			edit(profile)
			c, ok := tryStackConfiguration(copied)
			if !ok {
				return // the manifest schema already refuses it
			}
			if _, err := RenderProvisionedAccess(c); err == nil {
				t.Fatal("broad profile accepted")
			}
		})
	}
}

func TestApplicationURIIsPrivateTLSAndScoped(t *testing.T) {
	password, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	p := AccessProfile{Name: "application", User: "application-a", Databases: []string{"application"}}
	uri, err := ApplicationURI(p, password, "10.20.0.2", "rs0")
	if err != nil {
		t.Fatal(err)
	}
	value := string(uri.CopyBytes())
	if !strings.HasPrefix(value, "mongodb://application-a:") || !strings.Contains(value, "@10.20.0.2:27017/application?tls=true&authSource=admin&authMechanism=SCRAM-SHA-256&replicaSet=rs0") || strings.Contains(value, "tlsAllowInvalid") || strings.Contains(value, "directConnection") {
		t.Fatal("unsafe URI shape")
	}
	if strings.Contains(uri.String(), "mongodb") {
		t.Fatal("URI printable")
	}
	for _, address := range []string{"34.1.2.3", "10.20.0.2:1", "::1", "localhost"} {
		if _, err := ApplicationURI(p, password, address, "rs0"); err == nil {
			t.Fatal("non-private address accepted", address)
		}
	}
}

func TestApplicationURIBindsBothSlotsAndRejectsUnscopedInputs(t *testing.T) {
	password, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ab", "application", strings.Repeat("a", 31)} {
		for _, slot := range []string{"-a", "-b"} {
			p := AccessProfile{Name: name, User: name + slot, Databases: []string{"application"}}
			uri, err := ApplicationURI(p, password, "10.20.0.2", "rs0")
			if err != nil {
				t.Fatal("valid slot refused", len(name), slot)
			}
			value := uri.CopyBytes()
			valid := strings.HasPrefix(string(value), "mongodb://"+p.User+":") && strings.HasSuffix(string(value), "@10.20.0.2:27017/application?tls=true&authSource=admin&authMechanism=SCRAM-SHA-256&replicaSet=rs0")
			clear(value)
			if !valid {
				t.Fatal("slot or TLS settings changed")
			}
		}
	}
	for _, fault := range []string{"missing-name", "long-name", "foreign-user", "unsuffixed", "unknown-slot", "empty-database", "database-query", "database-path", "database-fragment", "admin", "config", "local", "later-database", "replica-query"} {
		t.Run(fault, func(t *testing.T) {
			p := AccessProfile{Name: "application", User: "application-b", Databases: []string{"application"}}
			replica := "rs0"
			switch fault {
			case "missing-name":
				p.Name = ""
			case "long-name":
				p.Name = strings.Repeat("a", 32)
				p.User = p.Name + "-b"
			case "foreign-user":
				p.User = "other-b"
			case "unsuffixed":
				p.User = p.Name
			case "unknown-slot":
				p.User = p.Name + "-c"
			case "empty-database":
				p.Databases = nil
			case "database-query":
				p.Databases[0] = "application?tls=false&unused="
			case "database-path":
				p.Databases[0] = "application/other"
			case "database-fragment":
				p.Databases[0] = "application#"
			case "admin", "config", "local":
				p.Databases[0] = fault
			case "later-database":
				p.Databases = append(p.Databases, "admin")
			case "replica-query":
				replica = "rs0&tls=false"
			}
			uri, err := ApplicationURI(p, password, "10.20.0.2", replica)
			if err == nil || len(uri.CopyBytes()) != 0 {
				t.Fatal("invalid profile returned a credential URI")
			}
		})
	}
}

// tryStackConfiguration reports whether the manifest is accepted at all, so
// refusal tests also cover inputs the schema already rejects.
func tryStackConfiguration(wire map[string]any) (config.ProvisioningConfiguration, bool) {
	raw, err := json.Marshal(wire)
	if err != nil {
		return config.ProvisioningConfiguration{}, false
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		return config.ProvisioningConfiguration{}, false
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	return c, err == nil
}
