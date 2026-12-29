// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This simulates only journal ordering. Production must supply the actual
// fsynced host-operation journal; no fixture proves Docker execution or custody.
type creationJournal struct {
	mu                      sync.Mutex
	intent                  bool
	receipt                 *CreationReceipt
	failBefore, failReceipt bool
	job                     Job
}

func (j *creationJournal) BeforeCreate(ctx context.Context, job Job, daemon string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.intent || j.failBefore || ctx.Err() != nil || daemon != "fictional-daemon-id" || job.SHA256() != j.job.SHA256() {
		return errors.New("refused")
	}
	j.intent = true
	return nil
}
func (j *creationJournal) RecordCreated(ctx context.Context, r CreationReceipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.intent || j.receipt != nil || j.failReceipt || ctx.Err() != nil {
		return errors.New("record refused")
	}
	j.receipt = &r
	return nil
}

func creationFixture(t *testing.T, mode string, journal *creationJournal, extra ...http.HandlerFunc) (*Client, Job, *atomic.Int32) {
	t.Helper()
	r, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	r.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(r, now)
	if err != nil {
		t.Fatal(err)
	}
	journal.job = job
	creates := &atomic.Int32{}
	path, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/create":
			creates.Add(1)
			journal.mu.Lock()
			hasIntent := journal.intent
			journal.mu.Unlock()
			if !hasIntent {
				t.Error("provider reached before durable intent hook")
			}
			if r.Method != http.MethodPost || r.URL.Query().Get("platform") != "linux/amd64" || r.URL.Query().Get("name") != job.Name() || r.Header.Get("Content-Type") != "application/json" {
				t.Error("unexpected creation request")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(body, job.JSON()) {
				t.Error("created unapproved body")
			}
			if mode == "disconnect" {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			if mode == "conflict" {
				w.WriteHeader(409)
				_, _ = fmt.Fprint(w, `{"message":"synthetic-sensitive-details"}`)
				return
			}
			w.WriteHeader(201)
			switch mode {
			case "bad ID":
				_, _ = fmt.Fprint(w, `{"Id":"short","Warnings":[]}`)
			case "duplicate":
				_, _ = fmt.Fprintf(w, `{"Id":%q,"Id":%q,"Warnings":[]}`, testID, testID)
			case "warning":
				_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":["synthetic-sensitive-warning"]}`, testID)
			case "missing warnings":
				_, _ = fmt.Fprintf(w, `{"Id":%q}`, testID)
			case "null warnings":
				_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":null}`, testID)
			default:
				_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":[]}`, testID)
			}
		default:
			if len(extra) > 0 {
				extra[0](w, r)
				return
			}
			t.Errorf("unexpected endpoint (no start/pull/delete permitted): %s", r.URL.Path)
			w.WriteHeader(400)
		}
	})
	c, err := openFixture(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, job, creates
}

func TestCreatePersistsFullIdentityWithoutStarting(t *testing.T) {
	journal := &creationJournal{}
	c, job, creates := creationFixture(t, "success", journal)
	created, err := CreateJob(context.Background(), c, job, journal)
	if err != nil {
		t.Fatal(err)
	}
	r := created.Receipt()
	if r.ContainerID != testID || r.DaemonID != "fictional-daemon-id" || r.JobSHA256 != job.SHA256() || r.Schema != "HostContainerCreationV1" || r.ObservedAt.IsZero() || journal.receipt == nil {
		t.Fatal("missing authoritative identity or receipt")
	}
	if _, err := CreateJob(context.Background(), c, job, journal); err == nil {
		t.Fatal("replayed single-use authority")
	}
	if creates.Load() != 1 {
		t.Fatal("creation retried")
	}
}

func TestCreateRefusalsNeverDispatch(t *testing.T) {
	for _, failure := range []string{"authority", "intent", "cancelled", "expired", "zero job"} {
		t.Run(failure, func(t *testing.T) {
			journal := &creationJournal{}
			c, job, creates := creationFixture(t, "success", journal)
			var authority CreationAuthority = journal
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch failure {
			case "authority":
				authority = nil
			case "intent":
				journal.failBefore = true
			case "cancelled":
				cancel()
			case "expired":
				job.request.ExpiresAt = time.Now().Add(-time.Minute)
			case "zero job":
				job = Job{}
			}
			if _, err := CreateJob(ctx, c, job, authority); err == nil {
				t.Fatal("unsafe creation admitted")
			}
			if creates.Load() != 0 {
				t.Fatal("refusal reached provider")
			}
		})
	}
}

func TestCreateAmbiguityNeverRetriesOrInventsCustody(t *testing.T) {
	for _, failure := range []string{"disconnect", "conflict", "bad ID", "duplicate", "warning", "missing warnings", "null warnings", "receipt"} {
		t.Run(failure, func(t *testing.T) {
			journal := &creationJournal{failReceipt: failure == "receipt"}
			c, job, creates := creationFixture(t, failure, journal)
			result, err := CreateJob(context.Background(), c, job, journal)
			if err == nil || strings.Contains(err.Error(), "synthetic-sensitive") || result.Receipt().ContainerID != "" {
				t.Fatal("ambiguous creation accepted or leaked")
			}
			if _, err := CreateJob(context.Background(), c, job, journal); err == nil {
				t.Fatal("retried ambiguous creation")
			}
			if creates.Load() != 1 {
				t.Fatal("provider was retried")
			}
			var evidence *CreationEvidenceError
			knownID := failure == "receipt" || failure == "warning" || failure == "missing warnings" || failure == "null warnings"
			if errors.As(err, &evidence) != knownID {
				t.Fatal("lost known creation evidence")
			}
			if evidence != nil && evidence.Receipt().ContainerID != testID {
				t.Fatal("incorrect failure evidence")
			}
			expectedID := failure == "warning" || failure == "missing warnings" || failure == "null warnings"
			if expectedID != (journal.receipt != nil) {
				t.Fatal("did not preserve known creation ID, or invented ID")
			}
		})
	}
}
