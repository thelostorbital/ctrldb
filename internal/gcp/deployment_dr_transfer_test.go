// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// drProvider simulates Storage Transfer, IAM and Storage as observed. Every
// mutation is logged so tests can prove ordering and no retries.
type drProvider struct {
	now                      time.Time
	agent                    string
	policy                   map[string]any
	job                      map[string]any
	operation                map[string]any
	home, dr                 []drTransferObject
	log                      []string
	failMutation             string
	foreignJob, noDelegation bool
	interrupted              time.Duration
	changedReadback          bool
	slowCreate               time.Duration
}

func newDRProvider() *drProvider {
	objects := []drTransferObject{{"staging/2026-10-06T20:30:00Z.pbm.json", "812", "AAAAAA==", "2026-10-06T20:31:00.123Z"}, {"staging/2026-10-06T20:30:00Z/rs0/metadata.json.s2", "4096", "BBBBBB==", "2026-10-06T20:31:00+00:00"}}
	return &drProvider{now: time.Date(2026, 10, 6, 21, 0, 30, 0, time.UTC), agent: "project-123456789012@storage-transfer-service.iam.gserviceaccount.com", policy: map[string]any{"etag": "BwXz"}, home: objects, dr: append([]drTransferObject(nil), objects...)}
}

// run starts the job's first operation at the provider's current time.
func (m *drProvider) run(done bool, status string) {
	m.job["latestOperationName"] = "transferOperations/transferJobs-ctrldb-1"
	m.operation = map[string]any{"name": "transferOperations/transferJobs-ctrldb-1", "done": done, "metadata": map[string]any{"status": status, "transferJobName": m.job["name"], "startTime": m.now.Format(time.RFC3339), "counters": map[string]any{"objectsCopiedToSink": "2"}}}
}

func (m *drProvider) ops() drTransferOperations {
	return drTransferOperations{
		now:   func() time.Time { return m.now },
		stage: func(string) {},
		wait: func(d time.Duration) error {
			m.log = append(m.log, "wait:"+d.String())
			if m.interrupted == d {
				return errors.New("synthetic lost ownership")
			}
			m.now = m.now.Add(d)
			return nil
		},
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			m.log = append(m.log, "read:"+t.Kind)
			var v any
			switch t.Kind {
			case "agent":
				v = map[string]string{"accountEmail": m.agent, "subjectId": "1234"}
			case "identity-policy":
				v = m.policy
			case "job":
				if m.foreignJob {
					v = map[string]any{"name": t.Name}
				} else if m.job != nil {
					job := map[string]any{}
					for k, value := range m.job {
						job[k] = value
					}
					if m.changedReadback {
						job["status"] = "DISABLED"
					}
					v = job
				}
			case "operation":
				v = m.operation
			case "objects":
				v = m.home
				if t.Name == "example-project-ctrldb-dr" {
					v = m.dr
				}
			}
			raw, _ := json.Marshal(v)
			return raw, nil
		},
		mutate: func(kind, name, resource string, body []byte) ([]byte, error) {
			m.log = append(m.log, "mutate:"+name)
			if m.failMutation == name {
				return nil, errors.New("synthetic uncertain outcome")
			}
			var request map[string]any
			_ = json.Unmarshal(body, &request)
			if kind == "delegation" {
				policy := request["policy"].(map[string]any)
				policy["etag"], policy["version"] = "BwX0", 1
				if !m.noDelegation {
					m.policy = policy
				}
				raw, _ := json.Marshal(policy)
				return raw, nil
			}
			m.now = m.now.Add(m.slowCreate)
			request["creationTime"] = m.now.Format(time.RFC3339)
			m.job = request
			raw, _ := json.Marshal(request)
			return raw, nil
		},
	}
}

func drFixture(t *testing.T) (drTransferSettings, func(*drProvider) (DeploymentDRTransfer, error)) {
	t.Helper()
	c, _ := monitoringStageConfiguration(t)
	settings, err := drTransferConfiguration(c)
	if err != nil {
		t.Fatal(err)
	}
	return settings, func(m *drProvider) (DeploymentDRTransfer, error) {
		return installDRTransfer(context.Background(), m.ops(), c, settings, "6002000000000000000002", "123456789012", "op-0001")
	}
}

func TestDRTransferDelegatesThenSchedulesTheFirstRunAfterPropagation(t *testing.T) {
	settings, run := drFixture(t)
	m := newDRProvider()
	got, err := run(m)
	if err != nil {
		t.Fatal(err, m.log)
	}
	// 21:00:30 + the (test-shortened) propagation wait + 7 min rounds up to the next whole minute.
	if want := time.Date(2026, 10, 6, 21, 8, 0, 0, time.UTC); !got.FirstRun.Equal(want) || got.Schema != "DeploymentDRTransferV2" || got.JobSHA256 != backupHash(got.JobBody) || got.Agent != m.agent {
		t.Fatal("incomplete record", got)
	}
	order := strings.Join(m.log, ",")
	delegate, wait, create := strings.Index(order, "mutate:dr-transfer-delegation"), strings.Index(order, "wait:"+drTransferDelegationWait.String()), strings.Index(order, "mutate:dr-transfer-job")
	if settle := strings.Index(order, "wait:"+drTransferAgentWait.String()); settle < strings.Index(order, "read:agent") || settle > delegate {
		t.Fatal("the agent was granted access as soon as it was read", m.log)
	}
	if delegate < 0 || wait < delegate || create < wait || strings.Count(order, "mutate:") != 2 || !strings.HasSuffix(order, "mutate:dr-transfer-job,read:job") {
		t.Fatal("job not created once after the delegation and read back", m.log)
	}
	var job drTransferJob
	raw, _ := json.Marshal(m.job)
	if json.Unmarshal(raw, &job) != nil || job.Schedule.RepeatInterval != "3600s" || job.Status != "ENABLED" || job.ServiceAccount != settings.transferEmail || job.TransferSpec.Options.DeleteSource || !job.TransferSpec.Options.DeleteSinkOnly || job.TransferSpec.Source.Path != settings.prefix || job.TransferSpec.Sink.Bucket != settings.dr {
		t.Fatal("unreviewed job", m.job)
	}
	if job.Schedule.Start != (drTransferDate{2026, 10, 6}) || job.Schedule.StartTime != (drTransferTimeOfDay{21, 8}) {
		t.Fatal("first run not scheduled after propagation", job.Schedule)
	}
	if late := drTransferFirstRun(time.Date(2026, 10, 6, 23, 55, 0, 0, time.UTC)); !late.Equal(time.Date(2026, 10, 7, 0, 2, 0, 0, time.UTC)) {
		t.Fatal("first run must move to the next day", late)
	}
}

func TestDRTransferRefusesWithoutRetry(t *testing.T) {
	_, run := drFixture(t)
	cases := map[string]struct {
		setup     func(*drProvider)
		mutations int
	}{
		"foreign agent": {func(m *drProvider) { m.agent = "service-123@other.iam.gserviceaccount.com" }, 0},
		"changed identity": {func(m *drProvider) {
			m.policy["bindings"] = []any{map[string]any{"role": "roles/owner", "members": []any{"user:x@example.invalid"}}}
		}, 0},
		"existing job":          {func(m *drProvider) { m.foreignJob = true }, 0},
		"uncertain delegate":    {func(m *drProvider) { m.failMutation = "dr-transfer-delegation" }, 1},
		"delegation not seen":   {func(m *drProvider) { m.noDelegation = true }, 1},
		"agent wait lost":       {func(m *drProvider) { m.interrupted = drTransferAgentWait }, 0},
		"propagation wait lost": {func(m *drProvider) { m.interrupted = drTransferDelegationWait }, 1},
		"uncertain job":         {func(m *drProvider) { m.failMutation = "dr-transfer-job" }, 2},
		"changed job":           {func(m *drProvider) { m.changedReadback = true }, 2},
		"created too late":      {func(m *drProvider) { m.slowCreate = drTransferPropagation + time.Minute }, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := newDRProvider()
			tc.setup(m)
			if _, err := run(m); err == nil {
				t.Fatal("unsafe DR copy accepted")
			}
			if n := strings.Count(strings.Join(m.log, ","), "mutate:"); n != tc.mutations {
				t.Fatal("unexpected mutations", m.log)
			}
			if tc.mutations > 0 && strings.HasPrefix(name, "uncertain") && !strings.HasPrefix(m.log[len(m.log)-1], "mutate:") {
				t.Fatal("continued after an uncertain mutation", m.log)
			}
		})
	}
}

func TestDRCopyCheckReportsTheFirstRunWithoutChangingAnything(t *testing.T) {
	settings, run := drFixture(t)
	cases := map[string]struct {
		setup func(*drProvider)
		state string
	}{
		"not yet started":   {func(m *drProvider) { m.now = m.now.Add(10 * time.Minute) }, "pending"},
		"never started":     {func(m *drProvider) { m.now = m.now.Add(drTransferPropagation + drTransferStartWait + time.Minute) }, "failed"},
		"running":           {func(m *drProvider) { m.run(false, "IN_PROGRESS") }, "pending"},
		"stalled":           {func(m *drProvider) { m.run(false, "IN_PROGRESS"); m.now = m.now.Add(drTransferRunWait) }, "failed"},
		"run failed":        {func(m *drProvider) { m.run(true, "FAILED") }, "failed"},
		"copied":            {func(m *drProvider) { m.run(true, "SUCCESS") }, "verified"},
		"missing DR object": {func(m *drProvider) { m.run(true, "SUCCESS"); m.dr = m.dr[:1] }, "failed"},
		"changed DR object": {func(m *drProvider) { m.run(true, "SUCCESS"); m.dr[1].CRC32C = "CCCCCC==" }, "failed"},
		"empty home":        {func(m *drProvider) { m.run(true, "SUCCESS"); m.home, m.dr = nil, nil }, "failed"},
		"newer home object": {func(m *drProvider) {
			m.run(true, "SUCCESS")
			m.home = append(m.home, drTransferObject{"staging/pbmPitr/later.oplog", "10", "DDDDDD==", m.now.Add(time.Minute).Format(time.RFC3339)})
		}, "verified"},
		"changed job": {func(m *drProvider) { m.job["status"] = "DISABLED" }, "failed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := newDRProvider()
			record, err := run(m)
			if err != nil {
				t.Fatal(err)
			}
			before := len(m.log)
			tc.setup(m)
			got, err := checkDRCopy(m.ops(), settings, record)
			if err != nil || got.State != tc.state {
				t.Fatal("state", got, err)
			}
			if tc.state == "verified" && got.Objects != 2 {
				t.Fatal("copied objects", got)
			}
			if strings.Contains(strings.Join(m.log[before:], ","), "mutate:") {
				t.Fatal("verification mutated", m.log)
			}
		})
	}
	m := newDRProvider()
	record, _ := run(m)
	record.JobBody = []byte(`{}`)
	if _, err := checkDRCopy(m.ops(), settings, record); err == nil {
		t.Fatal("altered record accepted")
	}
}

func TestDRTransferScheduleAndTargetsAreClosed(t *testing.T) {
	for value, ok := range map[string]bool{"1h": true, "6h": true, "24h": true, "15m": false, "90m": false, "25h": false, "0s": false, "": false} {
		if _, err := drTransferInterval(value); (err == nil) != ok {
			t.Fatal("schedule", value)
		}
	}
	settings, _ := drFixture(t)
	c, _ := monitoringStageConfiguration(t)
	first, name, err := renderDRTransferJob(c, settings, "op-0001", time.Date(2026, 10, 6, 21, 0, 0, 0, time.UTC))
	_, other, _ := renderDRTransferJob(c, settings, "op-0002", time.Date(2026, 10, 6, 21, 0, 0, 0, time.UTC))
	if err != nil || name == other || !drTransferJobName.MatchString(name) {
		t.Fatal("job name must be unique per operation", name, other)
	}
	write := drTransferWriteTarget{Account: "operator@example.invalid", Project: "example-project", Kind: "job", RequestID: "11111111-2222-4333-8444-555555555555", Body: first}
	if !write.valid() {
		t.Fatal("reviewed job rejected")
	}
	deleting := write
	deleting.Body = []byte(strings.Replace(string(first), `"deleteObjectsFromSourceAfterTransfer":false`, `"deleteObjectsFromSourceAfterTransfer":true`, 1))
	broad := write
	broad.Kind, broad.Name, broad.Body = "delegation", "6002000000000000000002", []byte(`{"policy":{"etag":"BwXz","bindings":[{"role":"roles/iam.serviceAccountTokenCreator","members":["user:x@example.invalid"]}]}}`)
	exact := broad
	exact.Body = []byte(`{"policy":{"etag":"BwXz","bindings":[{"role":"roles/iam.serviceAccountTokenCreator","members":["serviceAccount:project-123456789012@storage-transfer-service.iam.gserviceaccount.com"]}]}}`)
	if deleting.valid() || broad.valid() || !exact.valid() {
		t.Fatal("unreviewed mutation accepted")
	}
	read := drTransferReadTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789012", Kind: "objects", Name: settings.home, Prefix: "pbm/../x/"}
	if read.valid() {
		t.Fatal("traversing prefix accepted")
	}
}

// After the DR copy, the transfer identity's readback must accept exactly the
// reviewed delegation; before it, and on any other identity, none.
func TestTransferIdentityAcceptsOnlyTheReviewedDelegation(t *testing.T) {
	transfer, host := provisionedIdentityWire{UniqueID: "1111111111111"}, provisionedIdentityWire{UniqueID: "2222222222222"}
	agent := "serviceAccount:project-123456789@storage-transfer-service.iam.gserviceaccount.com"
	p := &approvedPrivateNetwork{identities: map[string]provisionedIdentityWire{"transfer-identity": transfer, "host-identity": host}}
	delegation := []iamBindingWire{{Role: "roles/iam.serviceAccountTokenCreator", Members: []string{agent}}}
	if !p.identityBindingsReviewed(transfer, nil) || p.identityBindingsReviewed(transfer, delegation) {
		t.Fatal("delegation accepted before the DR copy")
	}
	p.drDelegation = agent
	if !p.identityBindingsReviewed(transfer, delegation) || !p.identityBindingsReviewed(transfer, nil) {
		t.Fatal("reviewed delegation refused")
	}
	for name, bindings := range map[string][]iamBindingWire{
		"other role":   {{Role: "roles/owner", Members: []string{agent}}},
		"other member": {{Role: "roles/iam.serviceAccountTokenCreator", Members: []string{"user:x@example.com"}}},
		"extra member": {{Role: "roles/iam.serviceAccountTokenCreator", Members: []string{agent, "user:x@example.com"}}},
		"conditional":  {{Role: "roles/iam.serviceAccountTokenCreator", Members: []string{agent}, Condition: &iamConditionWire{Expression: "true"}}},
		"two bindings": append(append([]iamBindingWire{}, delegation...), iamBindingWire{Role: "roles/viewer", Members: []string{agent}}),
	} {
		if p.identityBindingsReviewed(transfer, bindings) {
			t.Fatal("accepted", name)
		}
	}
	if p.identityBindingsReviewed(host, delegation) {
		t.Fatal("delegation accepted on the host identity")
	}
}
