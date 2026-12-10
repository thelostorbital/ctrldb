// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

func jobFixture(t *testing.T) (JobRequest, time.Time) {
	t.Helper()
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return JobRequest{Layout: layout, ScriptID: "mdb-pbm-init", BundleSHA256: strings.Repeat("a", 64), ClaimSHA256: strings.Repeat("b", 64), OperationID: "op-0123456789abcdef", ReplicaSet: "exampleRS", MemberDNS: "db.example.internal", ExpiresAt: now.Add(5 * time.Minute)}, now
}

func TestJobHasFixedNonSecretExecutionBoundary(t *testing.T) {
	r, now := jobFixture(t)
	job, err := RenderJob(r, now)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Image, User, WorkingDir string
		Entrypoint, Cmd, Env    []string
		Labels                  map[string]string
		HostConfig              struct {
			AutoRemove, Privileged, ReadonlyRootfs  bool
			NetworkMode                             string
			RestartPolicy                           struct{ Name string }
			Mounts                                  []jobMount
			Tmpfs                                   map[string]string
			CapDrop, SecurityOpt                    []string
			Memory, MemorySwap, NanoCpus, PidsLimit int64
		}
	}
	if err := json.Unmarshal(job.JSON(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Image != host.MongoImage || body.User != "10001:10001" || strings.Join(body.Entrypoint, " ") != "/usr/bin/mongosh" || strings.Join(body.Cmd, " ") != "--nodb --norc --quiet --file /script.js" {
		t.Fatal("unfixed runtime")
	}
	h := body.HostConfig
	if h.AutoRemove || h.Privileged || !h.ReadonlyRootfs || h.NetworkMode != "host" || h.RestartPolicy.Name != "no" {
		t.Fatal("unsafe lifecycle or privileges")
	}
	if h.Memory != 512<<20 || h.MemorySwap != h.Memory || h.NanoCpus != 500000000 || h.PidsLimit != 64 {
		t.Fatal("missing resource bounds")
	}
	if strings.Join(h.CapDrop, ",") != "ALL" || strings.Join(h.SecurityOpt, ",") != "no-new-privileges:true" {
		t.Fatal("privilege escalation possible")
	}
	for _, destination := range []string{"/tmp", "/data/db", "/data/configdb"} {
		if h.Tmpfs[destination] == "" {
			t.Fatal("missing temporary mount")
		}
	}
	if len(h.Mounts) != 4 {
		t.Fatal("unexpected bind mounts")
	}
	for _, m := range h.Mounts {
		if m.Type != "bind" || !m.ReadOnly || !strings.HasPrefix(m.Source, r.Layout.StackDirectory()+"/") {
			t.Fatal("unsafe bind source")
		}
	}
	for _, value := range body.Env {
		if strings.Contains(value, "PASSWORD") || strings.Contains(value, "SECRET") {
			t.Fatal("secret environment input")
		}
	}
	if body.Labels["dev.ctrldb.claim-sha256"] != r.ClaimSHA256 || body.Labels["dev.ctrldb.script-sha256"] == "" {
		t.Fatal("missing audit binding")
	}
	if job.Name() != "ctrldb-example-op-0123456789abcdef-mdb-pbm-init" {
		t.Fatal("unbound job name")
	}
	original := string(job.JSON())
	bytes := job.JSON()
	bytes[0] = '!'
	if string(job.JSON()) != original {
		t.Fatal("mutable job body")
	}
	again, err := RenderJob(r, now)
	if err != nil || again.SHA256() != job.SHA256() {
		t.Fatal("non-deterministic approved body")
	}
}

func TestJobRejectsInvalidOrExpiredInputs(t *testing.T) {
	cases := map[string]func(*JobRequest){
		"script":     func(r *JobRequest) { r.ScriptID = "../delete" },
		"layout":     func(r *JobRequest) { r.Layout = hostlayout.Layout{} },
		"bundle":     func(r *JobRequest) { r.BundleSHA256 = "../foreign" },
		"claim":      func(r *JobRequest) { r.ClaimSHA256 = "" },
		"operation":  func(r *JobRequest) { r.OperationID = "op-foreign" },
		"replica":    func(r *JobRequest) { r.ReplicaSet = "rs;command" },
		"dns":        func(r *JobRequest) { r.MemberDNS = "127.0.0.1" },
		"expired":    func(r *JobRequest) { r.ExpiresAt = r.ExpiresAt.Add(-time.Hour) },
		"too long":   func(r *JobRequest) { r.ExpiresAt = r.ExpiresAt.Add(hostsession.MaxDuration) },
		"fractional": func(r *JobRequest) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r, now := jobFixture(t)
			change(&r)
			if _, err := RenderJob(r, now); err == nil {
				t.Fatal("invalid job accepted")
			}
		})
	}
}

func TestJobMountsOnlyRequiredSecrets(t *testing.T) {
	for id, count := range map[string]int{"mdb-rs-init": 2, "mdb-root-init": 3, "mdb-pbm-init": 4} {
		r, now := jobFixture(t)
		r.ScriptID = id
		job, err := RenderJob(r, now)
		if err != nil {
			t.Fatal(err)
		}
		var body struct{ HostConfig struct{ Mounts []jobMount } }
		if err := json.Unmarshal(job.JSON(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.HostConfig.Mounts) != count {
			t.Fatal("unneeded credentials exposed")
		}
	}
}
