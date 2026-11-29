// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/runner"
	monitoring "google.golang.org/api/monitoring/v3"
	"google.golang.org/api/option"
)

var errGoogleMonitoringRead = errors.New("monitoring inventory unavailable")

// googleMonitoringReadHTTP admits only GETs of one Monitoring collection and
// keeps the raw body of the last successful page. The readers project those
// raw pages exactly as the legacy programs projected the apitools JSON.
type googleMonitoringReadHTTP struct {
	base       http.RoundTripper
	host, path string
	// method is GET unless the read is a POST (an IAM policy read).
	method string
	// decoded compares the unescaped path (object names travel escaped).
	decoded bool
	raw     []byte
}

func (t *googleMonitoringReadHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	method := t.method
	if method == "" {
		method = http.MethodGet
	}
	if req == nil || req.URL == nil || req.Method != method || req.URL.Scheme != "https" || req.URL.Host != t.host || req.URL.User != nil || req.URL.Fragment != "" ||
		(!t.decoded && req.URL.EscapedPath() != t.path) || (t.decoded && req.URL.Path != t.path) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil {
		return nil, errGoogleMonitoringRead
	}
	t.raw = nil
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || len(raw) > 4<<20 {
		return nil, errGoogleMonitoringRead
	}
	if res.StatusCode == http.StatusOK {
		t.raw = bytes.Clone(raw)
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// readGuardClient confirms the selected identity and returns an HTTP client
// whose only transport is the given GET guard (20-second timeout, no redirect).
func (r *googleIdentityReader) readGuardClient(ctx context.Context, identity googleIdentityTarget, transport *googleMonitoringReadHTTP) (*http.Client, *slog.Logger, error) {
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, nil, errGoogleMonitoringRead
	}
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		r.closeIdle()
		return nil, nil, errGoogleMonitoringRead
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		r.closeIdle()
		return nil, nil, errGoogleMonitoringRead
	}
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	return hc, logger, nil
}

// monitoringAPI returns a Monitoring client behind the read guard for one
// collection path.
func (r *googleIdentityReader) monitoringAPI(ctx context.Context, identity googleIdentityTarget, transport *googleMonitoringReadHTTP) (*monitoring.Service, func(), error) {
	hc, logger, err := r.readGuardClient(ctx, identity, transport)
	if err != nil {
		return nil, nil, err
	}
	api, err := monitoring.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://monitoring.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		r.closeIdle()
		return nil, nil, errGoogleMonitoringRead
	}
	return api, r.closeIdle, nil
}

// monitoringJSON decodes provider JSON keeping number text, as the programs
// re-emitted the provider's own values.
func monitoringJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.More() {
		return errGoogleMonitoringRead
	}
	return nil
}

// monitoringEncode is the programs' sorted, compact output.
func monitoringEncode(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// monitoringPages lists one collection page by page (bounded, no repeated
// token). Each page may carry only the allowed top-level keys.
func (r *googleIdentityReader) monitoringPages(ctx context.Context, identity googleIdentityTarget, collection string, maxPages int, allowed []string, list func(api *monitoring.Service, token string) error, each func(map[string]json.RawMessage) error) error {
	transport := &googleMonitoringReadHTTP{base: r.base, host: "monitoring.googleapis.com", path: "/v3/projects/" + identity.Project + "/" + collection}
	api, done, err := r.monitoringAPI(ctx, identity, transport)
	if err != nil {
		return err
	}
	defer done()
	token, seen := "", map[string]bool{}
	for range maxPages {
		if err := list(api, token); err != nil || transport.raw == nil || ctx.Err() != nil {
			return errGoogleMonitoringRead
		}
		var page map[string]json.RawMessage
		if monitoringJSON(transport.raw, &page) != nil || page == nil {
			return errGoogleMonitoringRead
		}
		for key := range page {
			if !slices.Contains(allowed, key) {
				return errGoogleMonitoringRead
			}
		}
		if err := each(page); err != nil {
			return err
		}
		next := ""
		if raw, ok := page["nextPageToken"]; ok && json.Unmarshal(raw, &next) != nil {
			return errGoogleMonitoringRead
		}
		if next == "" {
			return nil
		}
		if len(next) > 4096 || seen[next] {
			return errGoogleMonitoringRead
		}
		seen[next], token = true, next
	}
	return errGoogleMonitoringRead
}

func monitoringItems(page map[string]json.RawMessage, key string) ([]map[string]any, error) {
	raw, ok := page[key]
	if !ok {
		return nil, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errGoogleMonitoringRead
	}
	var items []map[string]any
	if monitoringJSON(raw, &items) != nil || slices.ContainsFunc(items, func(item map[string]any) bool { return item == nil }) {
		return nil, errGoogleMonitoringRead
	}
	return items, nil
}

// monitoringOwned reports whether name is projects/<project or number>/<collection>/<id>.
func monitoringOwned(item map[string]any, project, number, collection string) ([]string, bool) {
	name, _ := item["name"].(string)
	parts := strings.Split(name, "/")
	return parts, len(parts) == 4 && parts[0] == "projects" && (parts[1] == project || parts[1] == number) && parts[2] == collection
}

func monitoringProject(item map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, key := range keys {
		if value, ok := item[key]; ok {
			out[key] = value
		}
	}
	return out
}

// monitoringChannels is the closed notification-channel inventory
// (MonitoringChannelsV1): configuration fields only, email labels exact.
func (r *googleIdentityReader) monitoringChannels(ctx context.Context, t monitoringChannelsTarget) ([]byte, error) {
	if !t.valid() {
		return nil, errGoogleMonitoringRead
	}
	channels := []map[string]any{}
	ids := map[string]bool{}
	err := r.monitoringPages(ctx, googleIdentityTarget{t.Account, t.Project, t.ProjectNumber}, "notificationChannels", 100, []string{"notificationChannels", "nextPageToken", "totalSize"},
		func(api *monitoring.Service, token string) error {
			call := api.Projects.NotificationChannels.List("projects/" + t.Project).PageSize(100)
			if token != "" {
				call = call.PageToken(token)
			}
			_, err := call.Context(ctx).Do()
			return err
		},
		func(page map[string]json.RawMessage) error {
			items, err := monitoringItems(page, "notificationChannels")
			if err != nil {
				return err
			}
			for _, item := range items {
				parts, ok := monitoringOwned(item, t.Project, t.ProjectNumber, "notificationChannels")
				if !ok {
					return errGoogleMonitoringRead
				}
				id := parts[3]
				if n, err := strconv.ParseUint(id, 10, 64); err != nil || n == 0 || strconv.FormatUint(n, 10) != id || ids[id] {
					return errGoogleMonitoringRead
				}
				ids[id] = true
				projected := monitoringProject(item, "name", "type", "enabled", "verificationStatus")
				if item["type"] == "email" {
					labels, _ := item["labels"].(map[string]any)
					if _, ok := labels["email_address"]; !ok || len(labels) != 1 {
						return errGoogleMonitoringRead
					}
					projected["labels"] = labels
				}
				channels = append(channels, projected)
				if len(channels) > 4000 {
					return errGoogleMonitoringRead
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(channels, func(a, b map[string]any) int {
		return strings.Compare(a["name"].(string)[strings.LastIndexByte(a["name"].(string), '/')+1:], b["name"].(string)[strings.LastIndexByte(b["name"].(string), '/')+1:])
	})
	raw, err := monitoringEncode(map[string]any{"account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "schema": "MonitoringChannelsV1", "channels": channels})
	if err != nil || len(raw) > 2<<20 {
		return nil, errGoogleMonitoringRead
	}
	return raw, nil
}

// monitoringPolicies is the managed alert-policy inventory
// (MonitoringPoliciesV1). The filter only narrows the listing; the caller
// still checks every label.
func (r *googleIdentityReader) monitoringPolicies(ctx context.Context, t monitoringPoliciesTarget) ([]byte, error) {
	if !t.valid() {
		return nil, errGoogleMonitoringRead
	}
	selector := `user_labels.managed_by = "ctrldb" AND user_labels.environment = "` + t.Environment + `"`
	policies := []map[string]any{}
	err := r.monitoringPages(ctx, googleIdentityTarget{t.Account, t.Project, t.ProjectNumber}, "alertPolicies", 20, []string{"alertPolicies", "nextPageToken", "totalSize"},
		func(api *monitoring.Service, token string) error {
			call := api.Projects.AlertPolicies.List("projects/" + t.Project).Filter(selector).PageSize(100)
			if token != "" {
				call = call.PageToken(token)
			}
			_, err := call.Context(ctx).Do()
			return err
		},
		func(page map[string]json.RawMessage) error {
			items, err := monitoringItems(page, "alertPolicies")
			if err != nil {
				return err
			}
			for _, item := range items {
				if _, ok := monitoringOwned(item, t.Project, t.ProjectNumber, "alertPolicies"); !ok {
					return errGoogleMonitoringRead
				}
				policies = append(policies, monitoringProject(item, "name", "displayName", "userLabels", "enabled", "combiner", "conditions", "notificationChannels", "alertStrategy"))
				if len(policies) > 200 {
					return errGoogleMonitoringRead
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(policies, func(a, b map[string]any) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
	raw, err := monitoringEncode(map[string]any{"account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "environment": t.Environment, "schema": "MonitoringPoliciesV1", "policies": policies})
	if err != nil || len(raw) > 2<<20 {
		return nil, errGoogleMonitoringRead
	}
	return raw, nil
}

// monitoringPublished is the host gauge publication for one VM
// (MonitoringPublishedV1): the CtrlDB descriptors and, once the heartbeat
// gauge exists, the latest heartbeat point of the last 20 minutes.
func (r *googleIdentityReader) monitoringPublished(ctx context.Context, t monitoringPublishedTarget, now time.Time) ([]byte, error) {
	if !t.valid() || now.IsZero() {
		return nil, errGoogleMonitoringRead
	}
	identity := googleIdentityTarget{t.Account, t.Project, t.ProjectNumber}
	parent := "projects/" + t.Project
	prefix := hostoperation.MetricPrefix
	descriptors := []map[string]any{}
	err := r.monitoringPages(ctx, identity, "metricDescriptors", 5, []string{"metricDescriptors", "nextPageToken"},
		func(api *monitoring.Service, token string) error {
			call := api.Projects.MetricDescriptors.List(parent).Filter(`metric.type = starts_with("` + prefix + `")`).PageSize(100)
			if token != "" {
				call = call.PageToken(token)
			}
			_, err := call.Context(ctx).Do()
			return err
		},
		func(page map[string]json.RawMessage) error {
			items, err := monitoringItems(page, "metricDescriptors")
			if err != nil {
				return err
			}
			for _, item := range items {
				kind, _ := item["type"].(string)
				name, _ := item["name"].(string)
				if !strings.HasPrefix(kind, prefix) || (name != parent+"/metricDescriptors/"+kind && name != "projects/"+t.ProjectNumber+"/metricDescriptors/"+kind) {
					return errGoogleMonitoringRead
				}
				labels := []map[string]any{}
				if raw, ok := item["labels"]; ok {
					list, ok := raw.([]any)
					if !ok {
						return errGoogleMonitoringRead
					}
					for _, value := range list {
						label, ok := value.(map[string]any)
						if !ok {
							return errGoogleMonitoringRead
						}
						valueType, present := label["valueType"]
						if !present {
							valueType = "STRING"
						}
						labels = append(labels, map[string]any{"key": label["key"], "valueType": valueType})
					}
				}
				for _, label := range labels {
					if _, ok := label["key"].(string); !ok {
						return errGoogleMonitoringRead
					}
				}
				slices.SortStableFunc(labels, func(a, b map[string]any) int { return strings.Compare(a["key"].(string), b["key"].(string)) })
				descriptors = append(descriptors, map[string]any{"type": kind, "metricKind": item["metricKind"], "valueType": item["valueType"], "labels": labels})
				if len(descriptors) > 50 {
					return errGoogleMonitoringRead
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	var heartbeat any
	if slices.ContainsFunc(descriptors, func(d map[string]any) bool { return d["type"] == prefix+"heartbeat" }) {
		transport := &googleMonitoringReadHTTP{base: r.base, host: "monitoring.googleapis.com", path: "/v3/" + parent + "/timeSeries"}
		api, done, err := r.monitoringAPI(ctx, identity, transport)
		if err != nil {
			return nil, err
		}
		defer done()
		now = now.UTC()
		_, err = api.Projects.TimeSeries.List(parent).Filter(`metric.type = "` + prefix + `heartbeat" AND metric.labels.vm = "` + t.VM + `"`).
			IntervalStartTime(now.Add(-20 * time.Minute).Format("2006-01-02T15:04:05Z")).IntervalEndTime(now.Format("2006-01-02T15:04:05Z")).
			View("FULL").PageSize(10).Context(ctx).Do()
		var page struct {
			TimeSeries []struct {
				Points []struct {
					Interval *struct {
						EndTime *string `json:"endTime"`
					} `json:"interval"`
				} `json:"points"`
			} `json:"timeSeries"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err != nil || transport.raw == nil || monitoringJSON(transport.raw, &page) != nil || len(page.TimeSeries) > 1 || page.NextPageToken != "" {
			return nil, errGoogleMonitoringRead
		}
		latest := ""
		for _, series := range page.TimeSeries {
			for _, point := range series.Points {
				if point.Interval == nil || point.Interval.EndTime == nil {
					return nil, errGoogleMonitoringRead
				}
				latest = max(latest, *point.Interval.EndTime)
			}
		}
		if latest != "" {
			heartbeat = latest
		}
	}
	slices.SortStableFunc(descriptors, func(a, b map[string]any) int { return strings.Compare(a["type"].(string), b["type"].(string)) })
	return monitoringEncode(map[string]any{"account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "vm": t.VM, "schema": "MonitoringPublishedV1", "descriptors": descriptors, "heartbeat": heartbeat})
}

// Monitoring reads under explicit ADC use the official client; otherwise the
// legacy embedded programs run. Both return the same closed projection.
func (c *ReadClient) readMonitoringPublished(ctx context.Context, request runner.Request, runtime sdkRuntime, target monitoringPublishedTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.monitoringPublished(ctx, target, c.clock().UTC())
	}
	out, err := c.boundary.runSDKMonitoringPublished(ctx, request, runtime, target)
	if err != nil || out.Stderr.String() != "" {
		return nil, errGoogleMonitoringRead
	}
	return out.Stdout, nil
}

func (c *ReadClient) readMonitoringPolicies(ctx context.Context, request runner.Request, runtime sdkRuntime, target monitoringPoliciesTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.monitoringPolicies(ctx, target)
	}
	out, err := c.boundary.runSDKMonitoringPolicies(ctx, request, runtime, target)
	if err != nil || out.Stderr.String() != "" {
		return nil, errGoogleMonitoringRead
	}
	return out.Stdout, nil
}
