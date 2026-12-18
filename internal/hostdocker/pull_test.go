// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
)

type imageJournal struct {
	intent                 atomic.Bool
	receipt                *ImageReceipt
	failBefore, failRecord bool
	cancel                 context.CancelFunc
}

func (j *imageJournal) BeforePull(ctx context.Context, ref, daemon string) error {
	if j.failBefore || ctx.Err() != nil || ref != host.MongoImage || daemon != "fictional-daemon-id" || !j.intent.CompareAndSwap(false, true) {
		return errors.New("refused")
	}
	if j.cancel != nil {
		j.cancel()
	}
	return nil
}
func (j *imageJournal) RecordImage(ctx context.Context, r ImageReceipt) error {
	if j.failRecord || ctx.Err() != nil || !j.intent.Load() {
		return errors.New("refused")
	}
	j.receipt = &r
	return nil
}
func pullFixture(t *testing.T, journal *imageJournal, stream, inspect string) (*Client, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	pulls, inspects := &atomic.Int32{}, &atomic.Int32{}
	socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/images/create":
			pulls.Add(1)
			if !journal.intent.Load() || r.Method != http.MethodPost || r.URL.Query().Get("fromImage") != host.MongoImage || r.URL.Query().Get("platform") != "linux/amd64" || len(r.URL.Query()) != 2 || r.Header.Get("X-Registry-Auth") != "" {
				t.Error("pull bypassed intent or fixed request")
			}
			_, _ = fmt.Fprint(w, stream)
		case api + "/images/" + host.MongoImage + "/json":
			inspects.Add(1)
			if r.Method != http.MethodGet {
				t.Error("unexpected inspection mutation")
			}
			_, _ = fmt.Fprint(w, inspect)
		default:
			t.Error("unexpected provider request")
			w.WriteHeader(400)
		}
	})
	c, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, pulls, inspects
}
func imageInspection() string {
	return fmt.Sprintf(`{"Id":%q,"Architecture":"amd64","Os":"linux","RepoDigests":[%q]}`, host.MongoImageConfigDigest, strings.TrimPrefix(host.MongoImage, "docker.io/library/"))
}
func TestVerifyPulledPBMImageRequiresPinnedConfig(t *testing.T) {
	inspection := func(config string) []byte {
		return []byte(fmt.Sprintf(`{"Id":%q,"Architecture":"amd64","Os":"linux","RepoDigests":[%q]}`, config, strings.TrimPrefix(host.PBMImage, "docker.io/")))
	}
	if got, err := verifyPulledImage(inspection(host.PBMImageConfigDigest), host.PBMImage); err != nil || got != host.PBMImageConfigDigest {
		t.Fatal("pinned PBM image rejected", err)
	}
	if _, err := verifyPulledImage(inspection("sha256:"+testID), host.PBMImage); err == nil {
		t.Fatal("PBM image with a different configuration digest accepted")
	}
}
func TestPullUsesDurableIntentAndDigestInspection(t *testing.T) {
	j := &imageJournal{}
	c, pulls, inspects := pullFixture(t, j, "{\"status\":\"Downloading\",\"progressDetail\":{\"current\":1,\"total\":2}}\r\n{}\r\n", imageInspection())
	receipt, err := c.PullImage(context.Background(), host.MongoImage, j)
	if err != nil || j.receipt == nil || *j.receipt != receipt || receipt.ConfigDigest != host.MongoImageConfigDigest || receipt.DaemonID != "fictional-daemon-id" || receipt.ObservedAt.IsZero() || pulls.Load() != 1 || inspects.Load() != 1 {
		t.Fatal("image availability not verified", err)
	}
	copied := *c
	if _, err := copied.PullImage(context.Background(), host.MongoImage, &imageJournal{}); err == nil || pulls.Load() != 1 {
		t.Fatal("copied client retried pull")
	}
}
func TestPullRefusalsBeforeDispatch(t *testing.T) {
	for _, failure := range []string{"foreign image", "missing authority", "intent failure", "cancelled", "cancel during intent", "gateway already bound"} {
		t.Run(failure, func(t *testing.T) {
			j := &imageJournal{}
			c, pulls, inspects := pullFixture(t, j, `{"status":"Downloaded"}`, imageInspection())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ref := host.MongoImage
			var authority ImageAuthority = j
			switch failure {
			case "foreign image":
				ref = "mongo:latest"
			case "missing authority":
				authority = nil
			case "intent failure":
				j.failBefore = true
			case "cancelled":
				cancel()
			case "cancel during intent":
				j.cancel = cancel
			case "gateway already bound":
				c.gatewayBound.Store(true)
			}
			if _, err := c.PullImage(ctx, ref, authority); err == nil || pulls.Load() != 0 || inspects.Load() != 0 {
				t.Fatal("rejected pull dispatched")
			}
		})
	}
}
func TestPullUncertainOutcomesFenceConnection(t *testing.T) {
	for _, failure := range []string{"empty", "error frame", "duplicate", "truncated", "junk", "unknown", "bad progress", "wrong digest", "wrong config", "wrong platform", "receipt failure"} {
		t.Run(failure, func(t *testing.T) {
			stream := `{"status":"Downloaded"}`
			inspect := imageInspection()
			j := &imageJournal{}
			switch failure {
			case "empty":
				stream = ""
			case "error frame":
				stream = `{"errorDetail":{"message":"synthetic-sensitive"},"error":"synthetic-sensitive"}`
			case "duplicate":
				stream = `{"status":"done","status":"bad"}`
			case "truncated":
				stream = `{"status":`
			case "junk":
				stream += "garbage"
			case "unknown":
				stream = `{"success":true}`
			case "bad progress":
				stream = `{"progressDetail":{"current":null}}`
			case "wrong digest":
				inspect = strings.ReplaceAll(inspect, "mongo@sha256:", "other@sha256:")
			case "wrong config":
				inspect = strings.ReplaceAll(inspect, host.MongoImageConfigDigest, "sha256:"+testID)
			case "wrong platform":
				inspect = strings.ReplaceAll(inspect, "amd64", "arm64")
			case "receipt failure":
				j.failRecord = true
			}
			c, pulls, _ := pullFixture(t, j, stream, inspect)
			if _, err := c.PullImage(context.Background(), host.MongoImage, j); err == nil || strings.Contains(err.Error(), "synthetic-sensitive") || j.receipt != nil {
				t.Fatal("uncertain pull accepted or leaked")
			}
			if _, err := c.PullImage(context.Background(), host.MongoImage, &imageJournal{}); err == nil || pulls.Load() != 1 {
				t.Fatal("uncertain pull retried")
			}
			select {
			case <-c.done:
			default:
				t.Fatal("uncertain pull left connection open")
			}
		})
	}
}

func TestPullStreamBoundsAndMalformedFrames(t *testing.T) {
	for _, stream := range []string{
		`null`, `[]`, `{"progressDetail":{"current":1,"current":2}}`,
		`{"status":null}`, `{"progressDetail":{"future":true}}`,
		`{"status":"` + strings.Repeat("x", responseLimit) + `"}`,
		strings.Repeat("{}\n", 65537),
		strings.Repeat(" ", 16<<20),
	} {
		response := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(stream))}
		if readPullResponse(response) == nil {
			t.Fatal("invalid or excessive stream accepted")
		}
	}
}

func TestPullInterruptionDoesNotRetryOrInspect(t *testing.T) {
	j := &imageJournal{}
	var pulls atomic.Int32
	socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/images/create":
			pulls.Add(1)
			if !j.intent.Load() {
				t.Error("dispatch before intent")
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		default:
			t.Error("continued after interrupted pull")
		}
	})
	c, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		if _, err := c.PullImage(context.Background(), host.MongoImage, j); err == nil {
			t.Fatal("interruption accepted")
		}
	}
	if pulls.Load() != 1 || j.receipt != nil {
		t.Fatal("retried or invented evidence")
	}
}
