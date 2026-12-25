// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type serviceStartJournal struct {
	serviceJournal
	startIntent                atomic.Bool
	started                    *ServiceStartReceipt
	failStart, failStartRecord bool
}

func (j *serviceStartJournal) BeforeServiceStart(ctx context.Context, r ServiceCreationReceipt, created time.Time) error {
	if ctx.Err() != nil || j.failStart || j.receipt == nil || *j.receipt != r || created.IsZero() || !j.startIntent.CompareAndSwap(false, true) {
		return errEngine
	}
	return nil
}
func (j *serviceStartJournal) RecordServiceStarted(ctx context.Context, r ServiceStartReceipt) error {
	if ctx.Err() != nil || !j.startIntent.Load() || j.failStartRecord {
		return errEngine
	}
	j.started = &r
	return nil
}
func TestMongoServiceStartRequiresOriginalContainerAndSingleIntent(t *testing.T) {
	for _, mode := range []string{"success", "wrong mount", "wrong ID", "refused", "record failure", "already started", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			service := serviceFixture(t)
			journal := &serviceStartJournal{failStart: mode == "refused", failStartRecord: mode == "record failure"}
			var created atomic.Bool
			var starts atomic.Int32
			socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = io.WriteString(w, versionResponse)
				case api + "/info":
					_, _ = io.WriteString(w, infoResponse)
				case api + "/containers/json":
					if !created.Load() {
						_, _ = io.WriteString(w, "[]")
					} else {
						_, _ = fmt.Fprintf(w, `[{"Id":%q,"Names":[%q]}]`, testID, "/"+service.name)
					}
				case api + "/containers/create":
					created.Store(true)
					w.WriteHeader(201)
					_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":[]}`, testID)
				case api + "/containers/" + testID + "/json":
					fixture := createdInspection(t, Job{body: service.body, name: service.name})
					fixture["Path"] = "/usr/bin/mongod"
					fixture["Mounts"].([]any)[0].(map[string]any)["RW"] = true
					if mode == "wrong mount" {
						fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
					}
					if mode == "wrong ID" {
						fixture["Id"] = "wrong"
					}
					if err := json.NewEncoder(w).Encode(fixture); err != nil {
						t.Error(err)
					}
				case api + "/containers/" + testID + "/start":
					starts.Add(1)
					if r.Method != "POST" || !journal.startIntent.Load() {
						t.Error("start without intent")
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
					if mode == "already started" {
						w.WriteHeader(304)
					} else {
						w.WriteHeader(204)
					}
				default:
					t.Error("unexpected provider request")
					w.WriteHeader(400)
				}
			})
			c, err := openFixture(context.Background(), socket)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			serviceHandle, err := c.CreateMongoService(context.Background(), service, journal)
			if err != nil {
				t.Fatal(err)
			}
			result, err := serviceHandle.Start(context.Background())
			if mode == "success" {
				if err != nil || journal.started == nil || !result.Receipt().ProviderAcknowledged || result.Receipt().Creation != serviceHandle.Receipt() {
					t.Fatal("missing recorded start acknowledgment")
				}
			} else if err == nil {
				t.Fatal("unverified start accepted")
			}
			if mode == "record failure" {
				var evidence *ServiceStartEvidenceError
				if !errors.As(err, &evidence) || evidence.Receipt().Creation.ContainerID != testID {
					t.Fatal("acknowledged identity lost")
				}
			}
			copy := serviceHandle
			if _, err := copy.Start(context.Background()); err == nil {
				t.Fatal("copied start replayed")
			}
			expected := int32(1)
			if mode == "wrong mount" || mode == "wrong ID" || mode == "refused" {
				expected = 0
			}
			if starts.Load() != expected {
				t.Fatal("unexpected start request count")
			}
		})
	}
}
