// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func claimedJob(t *testing.T, c *Claim, now time.Time) hostdocker.Job {
	t.Helper()
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	r := c.record.Request
	job, err := hostdocker.RenderJob(hostdocker.JobRequest{Layout: layout, ScriptID: r.Scripts[0], BundleSHA256: r.BundleSHA256, ClaimSHA256: c.Digest(), OperationID: r.OperationID, ReplicaSet: r.ReplicaSet, MemberDNS: r.MemberDNS, ExpiresAt: r.ExpiresAt}, now)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestForeignStagingRootCannotAuthorizeContainerMounts(t *testing.T) {
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
	if err != nil {
		t.Fatal(err)
	}
	job := claimedJob(t, c, now)
	// The real temp root is not /opt/ctrldb-example. The production authority
	// must reject it; tests do not substitute a fake root identity check.
	if _, err := staged.AuthorizeCreation(context.Background(), attempt, job, now); err == nil {
		t.Fatal("foreign root authorized Docker mounts")
	}
	name := "operation-" + c.record.Request.OperationID + "-" + attempt.script.ID() + ".container.intent.json"
	if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("refused root wrote container intent")
	}
}

func TestContainerReceiptCodecPersistsIdentityOnce(t *testing.T) {
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
	if err != nil {
		t.Fatal(err)
	}
	job := claimedJob(t, c, now)
	// Construct post-intent state solely to test the receipt writer. This is
	// not evidence of production BeforeCreate or a real Docker creation.
	authority := &creationAuthority{staged: staged, attempt: attempt, job: job, intentRecorded: true, consumed: true, daemon: "fictional-daemon-id", startedAt: now}
	receipt := hostdocker.CreationReceipt{Schema: "HostContainerCreationV1", DaemonID: "fictional-daemon-id", ContainerID: strings.Repeat("a", 64), JobSHA256: job.SHA256(), Name: job.Name(), ObservedAt: now.Add(time.Second), Warnings: 0}
	if err := authority.RecordCreated(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	name := "operation-" + c.record.Request.OperationID + "-" + attempt.script.ID() + ".container.result.json"
	data, err := c.root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ClaimSHA256 string                     `json:"claimSHA256"`
		Receipt     hostdocker.CreationReceipt `json:"receipt"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.ClaimSHA256 != c.Digest() || got.Receipt != receipt {
		t.Fatal("creation identity not durably bound")
	}
	if err := authority.RecordCreated(context.Background(), receipt); err == nil {
		t.Fatal("receipt overwritten")
	}
}

func TestContainerReceiptRefusesAbsentIntentAndMismatchedIdentity(t *testing.T) {
	for _, failure := range []string{"intent", "daemon", "container", "job", "name", "time", "claim"} {
		t.Run(failure, func(t *testing.T) {
			c, m, now := stageFixture(t)
			staged := stageAsTestUser(t, c, m, now)
			attempt, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], now)
			if err != nil {
				t.Fatal(err)
			}
			job := claimedJob(t, c, now)
			authority := &creationAuthority{staged: staged, attempt: attempt, job: job, intentRecorded: true, daemon: "fictional-daemon-id", startedAt: now}
			r := hostdocker.CreationReceipt{Schema: "HostContainerCreationV1", DaemonID: authority.daemon, ContainerID: strings.Repeat("a", 64), JobSHA256: job.SHA256(), Name: job.Name(), ObservedAt: now, Warnings: 0}
			switch failure {
			case "intent":
				authority.intentRecorded = false
			case "daemon":
				r.DaemonID = "other-daemon"
			case "container":
				r.ContainerID = "short"
			case "job":
				r.JobSHA256 = strings.Repeat("b", 64)
			case "name":
				r.Name = "foreign"
			case "time":
				r.ObservedAt = now.Add(-time.Second)
			case "claim":
				if err := c.root.WriteFile(claimName, []byte("corrupt"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := authority.RecordCreated(context.Background(), r); err == nil {
				t.Fatal("unbound receipt accepted")
			}
			name := "operation-" + c.record.Request.OperationID + "-" + attempt.script.ID() + ".container.result.json"
			if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("invalid receipt persisted")
			}
		})
	}
}
