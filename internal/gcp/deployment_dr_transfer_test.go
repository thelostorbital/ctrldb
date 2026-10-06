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
// mutation and wait is logged so tests can prove ordering and no retries.
type drProvider struct {
	now                      time.Time
	agent                    string
	policy                   map[string]any
	job                      map[string]any
	operationAfter           int
	jobReads                 int
	status                   string
	home, dr                 []drTransferObject
	log                      []string
	failMutation             string
	foreignJob, noDelegation bool
}

func newDRProvider() *drProvider {
	objects := []drTransferObject{{"staging/2026-10-06T20:30:00Z.pbm.json", "812", "AAAAAA=="}, {"staging/2026-10-06T20:30:00Z/rs0/metadata.json.s2", "4096", "BBBBBB=="}}
	return &drProvider{now: time.Date(2026, 10, 6, 21, 0, 0, 0, time.UTC), agent: "project-123456789012@storage-transfer-service.iam.gserviceaccount.com", policy: map[string]any{"etag": "BwXz"}, operationAfter: 2, status: "SUCCESS", home: objects, dr: append([]drTransferObject(nil), objects...)}
}

func (m *drProvider) ops() drTransferOperations {
	return drTransferOperations{
		now: func() time.Time { return m.now },
		wait: func(_ context.Context, d time.Duration) error {
			m.log = append(m.log, "wait:"+d.String())
			m.now = m.now.Add(d)
			return nil
		},
		stage: func(string) {},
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
					m.jobReads++
					if m.jobReads >= m.operationAfter {
						m.job["latestOperationName"] = "transferOperations/transferJobs-ctrldb-1"
					}
					v = m.job
				}
			case "operation":
				v = map[string]any{"name": t.Name, "done": true, "metadata": map[string]any{"status": m.status, "transferJobName": m.job["name"], "counters": map[string]any{"objectsCopiedToSink": "2"}}}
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

func TestDRTransferDelegatesWaitsCreatesAndProvesFirstRun(t *testing.T) {
	settings, run := drFixture(t)
	m := newDRProvider()
	got, err := run(m)
	if err != nil {
		t.Fatal(err, m.log)
	}
	if !got.CopyVerified || got.Objects != 2 || !strings.HasPrefix(got.Operation, "transferOperations/") || got.Agent != m.agent {
		t.Fatal("incomplete proof", got)
	}
	order := strings.Join(m.log, ",")
	delegate, propagate, create := strings.Index(order, "mutate:dr-transfer-delegation"), strings.Index(order, "wait:"+drTransferPropagation.String()), strings.Index(order, "mutate:dr-transfer-job")
	if delegate < 0 || propagate < delegate || create < propagate || strings.Count(order, "mutate:") != 2 {
		t.Fatal("job created before the delegation could propagate", m.log)
	}
	var job drTransferJob
	raw, _ := json.Marshal(m.job)
	if json.Unmarshal(raw, &job) != nil || job.Schedule.RepeatInterval != "3600s" || job.Status != "ENABLED" || job.ServiceAccount != settings.transferEmail || job.TransferSpec.Options.DeleteSource || !job.TransferSpec.Options.DeleteSinkOnly || job.TransferSpec.Source.Path != settings.prefix || job.TransferSpec.Sink.Bucket != settings.dr {
		t.Fatal("unreviewed job", m.job)
	}
	if _, ok := m.job["schedule"].(map[string]any)["startTimeOfDay"]; ok {
		t.Fatal("first run deferred to a later day")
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
		"existing job":        {func(m *drProvider) { m.foreignJob = true }, 0},
		"uncertain delegate":  {func(m *drProvider) { m.failMutation = "dr-transfer-delegation" }, 1},
		"delegation not seen": {func(m *drProvider) { m.noDelegation = true }, 1},
		"uncertain job":       {func(m *drProvider) { m.failMutation = "dr-transfer-job" }, 2},
		"never started":       {func(m *drProvider) { m.operationAfter = 1 << 30 }, 2},
		"run failed":          {func(m *drProvider) { m.status = "FAILED" }, 2},
		"missing DR object":   {func(m *drProvider) { m.dr = m.dr[:1] }, 2},
		"changed DR object":   {func(m *drProvider) { m.dr[1].CRC32C = "CCCCCC==" }, 2},
		"empty home":          {func(m *drProvider) { m.home, m.dr = nil, nil }, 2},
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
