// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func pbmStageFixture(t *testing.T) (*StagedInputs, *StagedMongoInputs, host.Secret, time.Time) {
	t.Helper()
	c, engine, material, now := mongoStageFixture(t)
	root, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	jobs := stageAsTestUser(t, c, Materials{CA: material.CA, RootPassword: root, PBMPassword: password}, now)
	mongo, err := c.stageMongoInputs(context.Background(), engine, netip.MustParseAddr("10.20.0.2"), material, now, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mongo.Close)
	t.Cleanup(func() { _ = c.root.Chmod("tls/pbm", 0700) })
	return jobs, mongo, password, now
}

func TestPBMStagingRejectsUnboundInputsBeforeMutation(t *testing.T) {
	for _, fault := range []string{"password", "expired", "cancelled", "started", "job drift", "mongo drift", "closed", "foreign claim", "not job inputs", "missing Mongo"} {
		t.Run(fault, func(t *testing.T) {
			jobs, mongo, password, now := pbmStageFixture(t)
			c := jobs.claim
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var err error
			switch fault {
			case "password":
				password, err = host.NewDatabasePassword()
			case "expired":
				now = c.record.Request.ExpiresAt
			case "cancelled":
				cancel()
			case "started":
				c.active = engineStartStep
			case "job drift":
				err = c.root.Chmod(jobs.files[0].name, 0600)
			case "mongo drift":
				err = c.root.Chmod("tls/mongod/ca.pem", 0600)
			case "closed":
				jobs.Close()
			case "foreign claim":
				other := *mongo
				other.inputs = &StagedInputs{claim: &Claim{}}
				mongo = &other
			case "not job inputs":
				jobs.jobInputs = false
			case "missing Mongo":
				mongo = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := jobs.stagePBMInputs(ctx, mongo, password, now, os.Geteuid(), os.Getegid()); err == nil || got != nil {
				t.Fatal("unbound inputs admitted")
			}
			for _, name := range []string{"pbm.inputs.intent.json", "secrets/pbm-agent.yaml", "tls/pbm"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refusal mutated host", name)
				}
			}
		})
	}
}

func TestPBMStagingPinsSecretAndDetectsDrift(t *testing.T) {
	for _, fault := range []string{"none", "config", "CA", "receipt", "directory", "closed copy", "config replacement"} {
		t.Run(fault, func(t *testing.T) {
			jobs, mongo, password, now := pbmStageFixture(t)
			c := jobs.claim
			s, err := jobs.stagePBMInputs(context.Background(), mongo, password, now, os.Geteuid(), os.Getegid())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.Verify(context.Background(), now) != nil {
				t.Fatal("fresh inputs rejected")
			}
			expected, err := host.NewPBMAgentConfig(c.record.Request.ReplicaSet, password)
			if err != nil {
				t.Fatal(err)
			}
			actual, err := c.root.ReadFile("secrets/pbm-agent.yaml")
			if err != nil || !bytes.Equal(actual, expected.CopyBytes()) {
				t.Fatal("staged credential configuration differs")
			}
			clear(actual)
			for _, file := range s.inputs.files {
				info, err := c.root.Lstat(file.name)
				if err != nil || info.Mode().Perm() != 0400 {
					t.Fatal("unprotected file")
				}
			}
			for _, name := range []string{"pbm.inputs.intent.json", "pbm.inputs.result.json"} {
				data, err := c.root.ReadFile(name)
				if err != nil || bytes.Contains(data, password.CopyBytes()) || bytes.Contains(data, []byte("mongodb://")) {
					t.Fatal("secret in receipt")
				}
			}
			switch fault {
			case "config":
				err = c.root.Chmod("secrets/pbm-agent.yaml", 0600)
			case "CA":
				err = c.root.Chmod("tls/pbm/ca.pem", 0600)
			case "receipt":
				err = c.root.WriteFile("pbm.inputs.result.json", []byte("tampered"), 0600)
			case "directory":
				err = c.root.Chmod("tls/pbm", 0700)
			case "closed copy":
				copy := *s
				copy.Close()
			case "config replacement":
				if err = c.root.Remove("secrets/pbm-agent.yaml"); err != nil {
					t.Fatal(err)
				}
				err = c.root.WriteFile("secrets/pbm-agent.yaml", expected.CopyBytes(), 0400)
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "none" && s.Verify(context.Background(), now) == nil {
				t.Fatal("drift accepted")
			}
			if _, err := jobs.stagePBMInputs(context.Background(), mongo, password, now, os.Geteuid(), os.Getegid()); err == nil {
				t.Fatal("staging replayed")
			}
			if _, err := c.root.Lstat("secrets/pbm-agent.yaml"); err != nil {
				t.Fatal("evidence erased")
			}
		})
	}
}

func TestPBMStagingDoesNotOverwriteExistingSecret(t *testing.T) {
	jobs, mongo, password, now := pbmStageFixture(t)
	c := jobs.claim
	name := "secrets/pbm-agent.yaml"
	if err := c.root.WriteFile(name, []byte("existing"), 0400); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := jobs.stagePBMInputs(context.Background(), mongo, password, now, os.Geteuid(), os.Getegid()); err == nil {
			t.Fatal("existing secret adopted")
		}
	}
	data, err := c.root.ReadFile(name)
	if err != nil || string(data) != "existing" {
		t.Fatal("existing secret changed")
	}
	if _, err := c.root.Lstat("pbm.inputs.intent.json"); err != nil {
		t.Fatal("partial attempt lost intent")
	}
	if _, err := c.root.Lstat("pbm.inputs.result.json"); !os.IsNotExist(err) {
		t.Fatal("partial attempt claimed success")
	}
}
