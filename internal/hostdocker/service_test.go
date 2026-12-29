// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"bytes"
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

func serviceFixture(t *testing.T) MongoService {
	t.Helper()
	request, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	request.ExpiresAt = now.Add(5 * time.Minute)
	service, err := RenderMongoService(MongoServiceRequest{Layout: request.Layout, ClaimSHA256: request.ClaimSHA256, BundleSHA256: request.BundleSHA256, OperationID: request.OperationID, ExpiresAt: request.ExpiresAt}, now)
	if err != nil {
		t.Fatal(err)
	}
	return service
}
func TestMongoServiceRecipeHasOneOwnedWritableBind(t *testing.T) {
	s := serviceFixture(t)
	var body map[string]any
	if err := json.Unmarshal(s.JSON(), &body); err != nil {
		t.Fatal(err)
	}
	h := body["HostConfig"].(map[string]any)
	mounts := h["Mounts"].([]any)
	writable := 0
	for _, raw := range mounts {
		m := raw.(map[string]any)
		readOnly, _ := m["ReadOnly"].(bool)
		if !readOnly {
			writable++
			if _, exists := m["ReadOnly"]; exists {
				t.Fatal("writable mount differs from pinned Docker omitempty encoding")
			}
			if m["Target"] != "/data/db" || m["Source"] != s.request.Layout.MongoDataDirectory() {
				t.Fatal("unexpected writable bind")
			}
		}
	}
	if writable != 1 || len(mounts) != 4 || h["Privileged"] != false || h["ReadonlyRootfs"] != true || h["PublishAllPorts"] != false {
		t.Fatal("unsafe service boundary")
	}
	tmpfs := h["Tmpfs"].(map[string]any)
	if tmpfs["/data/configdb"] == nil || tmpfs["/data/db"] != nil {
		t.Fatal("inherited volume not covered or data hidden")
	}
	copy := s.JSON()
	copy[0] = 'x'
	if s.JSON()[0] != '{' {
		t.Fatal("recipe mutable through returned bytes")
	}
}

type serviceJournal struct {
	intent                 atomic.Bool
	failBefore, failRecord bool
	receipt                *ServiceCreationReceipt
}

func (j *serviceJournal) BeforeServiceCreate(ctx context.Context, s MongoService, daemon string) error {
	if ctx.Err() != nil || j.failBefore || !j.intent.CompareAndSwap(false, true) || s.SHA256() == "" || daemon != "fictional-daemon-id" {
		return errEngine
	}
	return nil
}
func (j *serviceJournal) RecordServiceCreated(ctx context.Context, r ServiceCreationReceipt) error {
	if ctx.Err() != nil || !j.intent.Load() || j.failRecord {
		return errEngine
	}
	j.receipt = &r
	return nil
}
func TestMongoServiceCreationIsSingleAttemptAndPreservesReturnedID(t *testing.T) {
	for _, mode := range []string{"success", "occupied", "refused", "record failure", "warning", "bad ID", "conflict", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			s := serviceFixture(t)
			journal := &serviceJournal{failBefore: mode == "refused", failRecord: mode == "record failure"}
			var creates atomic.Int32
			socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = io.WriteString(w, versionResponse)
				case api + "/info":
					_, _ = io.WriteString(w, infoResponse)
				case api + "/containers/json":
					if mode == "occupied" {
						_, _ = fmt.Fprintf(w, `[{"Id":%q,"Names":["/existing"]}]`, testID)
					} else {
						_, _ = io.WriteString(w, "[]")
					}
				case api + "/containers/create":
					creates.Add(1)
					if !journal.intent.Load() {
						t.Error("provider reached without intent")
					}
					data, err := io.ReadAll(r.Body)
					if err != nil || !bytes.Equal(data, s.JSON()) || r.Method != "POST" || r.URL.Query().Get("name") != s.Name() || r.URL.Query().Get("platform") != "linux/amd64" {
						t.Error("unexpected creation request")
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
						_, _ = io.WriteString(w, `{"message":"sensitive provider text"}`)
						return
					}
					w.WriteHeader(201)
					switch mode {
					case "bad ID":
						_, _ = io.WriteString(w, `{"Id":"short","Warnings":[]}`)
					case "warning":
						_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":["sensitive warning"]}`, testID)
					default:
						_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":[]}`, testID)
					}
				default:
					t.Error("unexpected start/delete/other request")
					w.WriteHeader(400)
				}
			})
			c, err := openFixture(context.Background(), socket)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			result, err := c.CreateMongoService(context.Background(), s, journal)
			if mode == "success" {
				if err != nil || result.Receipt().ContainerID != testID || journal.receipt == nil {
					t.Fatal("creation not durably recorded")
				}
			} else if err == nil {
				t.Fatal("unsafe creation admitted")
			}
			if mode == "record failure" || mode == "warning" {
				var evidence *ServiceCreationEvidenceError
				if !errors.As(err, &evidence) || evidence.Receipt().ContainerID != testID {
					t.Fatal("returned provider ID lost")
				}
			}
			if _, err := c.CreateMongoService(context.Background(), s, &serviceJournal{}); err == nil {
				t.Fatal("creation retried")
			}
			expected := int32(1)
			if mode == "occupied" || mode == "refused" {
				expected = 0
			}
			if creates.Load() != expected {
				t.Fatal("unexpected mutation count")
			}
		})
	}
}

func TestMongoServiceCreatedInspectionRejectsMountDrift(t *testing.T) {
	service := serviceFixture(t)
	for _, fault := range []string{"none", "read only data", "writable TLS", "wrong source", "command", "missing parent", "writable parent"} {
		t.Run(fault, func(t *testing.T) {
			// Reuse only synthetic provider response construction, not job authority.
			fixture := createdInspection(t, Job{body: service.body, name: service.name})
			fixture["Path"] = "/usr/bin/mongod"
			mounts := fixture["Mounts"].([]any)
			mounts[0].(map[string]any)["RW"] = true
			switch fault {
			case "read only data":
				mounts[0].(map[string]any)["RW"] = false
			case "writable TLS":
				mounts[2].(map[string]any)["RW"] = true
			case "wrong source":
				mounts[0].(map[string]any)["Source"] = "/foreign"
			case "missing parent":
				delete(fixture["HostConfig"].(map[string]any)["Tmpfs"].(map[string]any), "/etc/mongodb")
			case "writable parent":
				fixture["HostConfig"].(map[string]any)["Tmpfs"].(map[string]any)["/run/secrets"] = "rw,mode=0777"
			case "command":
				fixture["Path"] = "/bin/sh"
			}
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyCreatedRecipe(data, service.body, service.name, "/usr/bin/mongod", CreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id"})
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("changed service accepted")
			}
		})
	}
}
