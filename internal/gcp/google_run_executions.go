// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	runapi "google.golang.org/api/run/v1"
)

// Creation and transition timestamps are needed only for the SDK's ordering.
// They are removed before the existing domain projection is hashed.
const googleRunExecutionsProjection = "items(metadata(name,namespace,uid,generation,labels,creationTimestamp),status(observedGeneration,runningCount,completionTime,conditions(type,status,lastTransitionTime))),metadata(continue),unreachable"

type googleRunExecutionsTarget struct {
	Identity googleIdentityTarget
	Region   string
	Job      string
}

func googleRunExecutionsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
}

func (c *ReadClient) googleRunExecutions(ctx context.Context, common commandContext, job string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !networkRegionPattern.MatchString(common.region) || !runJobNamePattern.MatchString(job) {
		return nil, googleRunExecutionsFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, bootstrapActivitySchema, globalArguments(common, "run", "jobs", "executions", "list", "--region="+common.region, "--job="+job, "--format="+bootstrapExecutionListFormat))
	}
	target := googleRunExecutionsTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.region, job}
	result, err := c.reusedReadFor(ctx, "google-run-executions", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.runExecutions(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) runExecutions(ctx context.Context, target googleRunExecutionsTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !networkRegionPattern.MatchString(target.Region) || !runJobNamePattern.MatchString(target.Job) {
		return nil, googleRunExecutionsFailure()
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, googleRunExecutionsFailure()
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target.Identity, creds)
	if err != nil {
		return nil, googleRunExecutionsFailure()
	}
	target.Identity.ProjectNumber = identity.ProjectNumber
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleRunExecutionsHTTP{base: r.base, target: target, dispatched: make(map[string]bool)}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleRunExecutionsFailure()
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := runapi.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://"+target.Region+"-run.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, googleRunExecutionsFailure()
	}
	rows := make([]googleRunExecutionRow, 0)
	seenTokens := map[string]bool{"": true}
	seenUIDs, seenNames := map[string]bool{}, map[string]bool{}
	for {
		// Match SDK ListExecutions: 100 per page, one explicit job label, all
		// continuation pages. Do sends once; the boundary also prevents retries.
		call := api.Namespaces.Executions.List("namespaces/" + identity.Project).LabelSelector("run.googleapis.com/job = " + target.Job).Limit(100).Fields(googleapi.Field(googleRunExecutionsProjection)).Context(ctx)
		if transport.token != "" {
			call.Continue(transport.token)
		}
		page, err := call.Do()
		if err != nil || page == nil || ctx.Err() != nil {
			return nil, googleRunExecutionsFailure()
		}
		for _, row := range transport.rows {
			if seenUIDs[row.uid] || seenNames[row.name] {
				return nil, googleRunExecutionsFailure()
			}
			seenUIDs[row.uid], seenNames[row.name] = true, true
			rows = append(rows, row)
		}
		token := ""
		if page.Metadata != nil {
			token = page.Metadata.Continue
		}
		if token == "" {
			break
		}
		if seenTokens[token] {
			return nil, googleRunExecutionsFailure()
		}
		seenTokens[token], transport.token = true, token
	}
	slices.SortFunc(rows, func(a, b googleRunExecutionRow) int {
		if a.unstarted != b.unstarted {
			if a.unstarted {
				return -1
			}
			return 1
		}
		if order := strings.Compare(b.sortTime, a.sortTime); order != 0 {
			return order
		}
		return strings.Compare(a.name, b.name)
	})
	projected := make([]json.RawMessage, 0, len(rows))
	for _, row := range rows {
		projected = append(projected, row.projected)
	}
	raw, err := json.Marshal(projected)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleRunExecutionsFailure()
	}
	return raw, nil
}

type googleRunExecutionsHTTP struct {
	base       http.RoundTripper
	target     googleRunExecutionsTarget
	token      string
	bytes      int64
	dispatched map[string]bool
	rows       []googleRunExecutionRow
}

func (t *googleRunExecutionsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := googleRunExecutionsFailure()
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Identity.Project) || !networkRegionPattern.MatchString(t.target.Region) || !runJobNamePattern.MatchString(t.target.Job) || req.URL.Scheme != "https" || req.URL.Host != t.target.Region+"-run.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/apis/run.googleapis.com/v1/namespaces/"+t.target.Identity.Project+"/executions" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("fields") != googleRunExecutionsProjection || q.Get("continue") != t.token || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("limit") != "100" || q.Get("labelSelector") != "run.googleapis.com/job = "+t.target.Job {
		return nil, invalid
	}
	for key, values := range q {
		if len(values) != 1 || (key != "fields" && key != "continue" && key != "alt" && key != "prettyPrint" && key != "limit" && key != "labelSelector") {
			return nil, invalid
		}
	}
	if t.dispatched == nil || t.dispatched[t.token] || t.bytes >= readStdoutLimit {
		return nil, invalid
	}
	t.dispatched[t.token] = true
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, invalid
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit-t.bytes+1))
	closeErr := res.Body.Close()
	t.bytes += int64(len(raw))
	if readErr != nil || closeErr != nil || t.bytes > readStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK {
		return nil, invalid
	}
	normalized, rows, err := googleRunExecutionPage(raw, t.target)
	if err != nil {
		return nil, invalid
	}
	t.rows = rows
	res.Body = io.NopCloser(bytes.NewReader(normalized))
	return res, nil
}
