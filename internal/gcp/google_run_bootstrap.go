// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	cloudscheduler "google.golang.org/api/cloudscheduler/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	runapi "google.golang.org/api/run/v1"
)

// The T7 bootstrap's Cloud Run job and Cloud Scheduler operations through the
// official clients. Each read returns the exact JSON projection the pinned
// CLI printed, so the existing parsers, seals and revisions are unchanged.
// Each write sends the body the CLI built, once, without retry, and waits as
// the CLI did. Nothing falls back to the CLI.

var (
	errGoogleRunBootstrap = errors.New("google run bootstrap operation refused or incomplete")
	// runBootstrapPollInterval paces the waits the CLI performed with its
	// condition pollers; tests shorten it.
	runBootstrapPollInterval = 2 * time.Second
)

const (
	runJobNonceLabel            = "client.knative.dev/nonce"
	runJobBreakglass            = "run.googleapis.com/binary-authorization-breakglass"
	runJobIdentityProjection    = "items(metadata(name,uid)),metadata(continue)"
	schedulerIdentityProjection = "jobs(name),nextPageToken"
)

// gcloudProjection renders the CLI's json(a.b,c.d) projection of a provider
// document. Lists are projected element by element and absent keys stay
// absent. The named int64 paths, which the API spells as decimal strings,
// become numbers as the CLI printed them.
func gcloudProjection(raw []byte, format string, numeric ...string) ([]byte, error) {
	inner, ok := strings.CutPrefix(format, "json(")
	inner, closed := strings.CutSuffix(inner, ")")
	if !ok || !closed {
		return nil, errGoogleRunBootstrap
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if decoder.Decode(&document) != nil || decoder.More() {
		return nil, errGoogleRunBootstrap
	}
	var paths [][]string
	for _, path := range strings.Split(inner, ",") {
		paths = append(paths, strings.Split(path, "."))
	}
	projected := gcloudProject(document, paths)
	for _, path := range numeric {
		if gcloudNumber(projected, strings.Split(path, ".")) != nil {
			return nil, errGoogleRunBootstrap
		}
	}
	if projected == nil {
		projected = map[string]any{}
	}
	return json.Marshal(projected)
}

func gcloudProject(value any, paths [][]string) any {
	switch typed := value.(type) {
	case []any:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, gcloudProject(item, paths))
		}
		return out
	case map[string]any:
		out := map[string]any{}
		groups := map[string][][]string{}
		order := []string{}
		for _, path := range paths {
			if _, seen := groups[path[0]]; !seen {
				order = append(order, path[0])
			}
			groups[path[0]] = append(groups[path[0]], path[1:])
		}
		for _, key := range order {
			child, present := typed[key]
			if !present {
				continue
			}
			whole := false
			var rest [][]string
			for _, path := range groups[key] {
				if len(path) == 0 {
					whole = true
				} else {
					rest = append(rest, path)
				}
			}
			if whole {
				out[key] = child
			} else if projected := gcloudProject(child, rest); projected != nil {
				out[key] = projected
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}

// gcloudNumber converts a decimal-string value at path (through lists) to a
// JSON number; a non-decimal string fails.
func gcloudNumber(value any, path []string) error {
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			if err := gcloudNumber(item, path); err != nil {
				return err
			}
		}
	case map[string]any:
		child, present := typed[path[0]]
		if !present {
			return nil
		}
		if len(path) > 1 {
			return gcloudNumber(child, path[1:])
		}
		text, isText := child.(string)
		if !isText {
			return nil
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != text {
			return errGoogleRunBootstrap
		}
		typed[path[0]] = json.Number(text)
	}
	return nil
}

// googleRunGuardHTTP admits only the operation's exact requests, checks a
// write's body against the intended document, bounds every response and
// keeps the last successful body for the projection.
type googleRunGuardHTTP struct {
	base    http.RoundTripper
	host    string
	allowed func(method, path string, query url.Values) bool
	expect  []byte
	// noBody admits one bodiless write (a retention lock) instead.
	noBody bool
	// keepLate keeps a complete successful response that arrived after the
	// request was canceled as raw evidence; the request still fails.
	keepLate bool
	writes   int
	raw      []byte
	status   int
	bytes    int64
}

func (t *googleRunGuardHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != t.host || req.URL.User != nil || req.URL.Fragment != "" ||
		(req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("X-HTTP-Method-Override") != "" {
		return nil, errGoogleRunBootstrap
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || !t.allowed(req.Method, req.URL.EscapedPath(), query) {
		return nil, errGoogleRunBootstrap
	}
	if req.Method != http.MethodGet && t.noBody {
		if (req.Body != nil && req.Body != http.NoBody) || t.writes > 0 {
			return nil, errGoogleRunBootstrap
		}
		t.writes++
	} else if req.Method != http.MethodGet {
		if req.Body == nil || req.Body == http.NoBody || t.expect == nil || t.writes > 0 {
			return nil, errGoogleRunBootstrap
		}
		sent, err := io.ReadAll(io.LimitReader(req.Body, runStdoutLimit+1))
		_ = req.Body.Close()
		if err != nil || len(sent) > runStdoutLimit || !sameIAMWriteJSON(sent, t.expect) {
			return nil, errGoogleRunBootstrap
		}
		t.writes++
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(sent))
		req.ContentLength = int64(len(sent))
		req.GetBody = nil
	} else if req.Body != nil && req.Body != http.NoBody {
		return nil, errGoogleRunBootstrap
	}
	t.raw, t.status = nil, 0
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errGoogleRunBootstrap
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, runStdoutLimit-t.bytes+1))
	closeErr := res.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || closeErr != nil || t.bytes > runStdoutLimit {
		return nil, errGoogleRunBootstrap
	}
	// The generated decoder matches keys case-insensitively and the
	// projection keeps exact keys, so a document with a case-folded
	// duplicate key would be read two ways. Refuse it before either, and
	// never keep it as late evidence either.
	folded := func() bool {
		inspect := json.NewDecoder(bytes.NewReader(raw))
		inspect.UseNumber()
		return inspectFoldedNetworkJSON(inspect) != nil
	}
	if req.Context().Err() != nil {
		if t.keepLate && res.StatusCode == http.StatusOK && !folded() {
			t.status, t.raw = res.StatusCode, bytes.Clone(raw)
		}
		return nil, errGoogleRunBootstrap
	}
	t.status = res.StatusCode
	if res.StatusCode == http.StatusOK {
		if folded() {
			return nil, errGoogleRunBootstrap
		}
		t.raw = bytes.Clone(raw)
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// runPlainQuery admits only the generated client's alt=json and
// prettyPrint=false parameters plus the named single-valued ones.
func runPlainQuery(q url.Values, extra ...string) bool {
	for key, values := range q {
		if len(values) != 1 {
			return false
		}
		switch {
		case key == "alt" && values[0] == "json", key == "prettyPrint" && values[0] == "false":
		case slices.Contains(extra, key):
		default:
			return false
		}
	}
	return true
}

// runBootstrapAPI verifies the identity and returns an HTTP client behind the
// guard for one operation.
func (r *googleIdentityReader) runBootstrapAPI(ctx context.Context, target googleIdentityTarget, guard *googleRunGuardHTTP) (*http.Client, *slog.Logger, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, nil, errGoogleRunBootstrap
	}
	if _, err := r.readWithCredentials(ctx, target, creds); err != nil {
		r.closeIdle()
		return nil, nil, errGoogleRunBootstrap
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	guard.base = r.base
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: guard})
	if err != nil {
		r.closeIdle()
		return nil, nil, errGoogleRunBootstrap
	}
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	return hc, logger, nil
}

func (r *googleIdentityReader) runJobsAPI(ctx context.Context, target googleIdentityTarget, region string, guard *googleRunGuardHTTP) (*runapi.APIService, error) {
	if !runRegionPattern.MatchString(region) {
		return nil, errGoogleRunBootstrap
	}
	guard.host = region + "-run.googleapis.com"
	hc, logger, err := r.runBootstrapAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	api, err := runapi.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://"+guard.host+"/"), option.WithLogger(logger))
	if err != nil {
		r.closeIdle()
		return nil, errGoogleRunBootstrap
	}
	return api, nil
}

func runJobPaths(project, name string) (collection, job string) {
	collection = "/apis/run.googleapis.com/v1/namespaces/" + project + "/jobs"
	return collection, collection + "/" + name
}

// runJobIdentities is `run jobs list --filter=metadata.name=NAME` with the
// identity projection: every page of the regional namespace, then the exact
// name.
func (r *googleIdentityReader) runJobIdentities(ctx context.Context, target googleIdentityTarget, region, name string) ([]byte, error) {
	collection, _ := runJobPaths(target.Project, name)
	guard := &googleRunGuardHTTP{allowed: func(method, path string, q url.Values) bool {
		return method == http.MethodGet && path == collection && runPlainQuery(q, "fields", "continue") && q.Get("fields") == runJobIdentityProjection
	}}
	api, err := r.runJobsAPI(ctx, target, region, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	matches, tokens, token := []map[string]any{}, map[string]bool{}, ""
	for {
		call := api.Namespaces.Jobs.List("namespaces/" + target.Project).Fields(googleapi.Field(runJobIdentityProjection)).Context(ctx)
		if token != "" {
			call = call.Continue(token)
		}
		if _, err := call.Do(); err != nil || guard.raw == nil {
			return nil, errGoogleRunBootstrap
		}
		var page struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
					UID  string `json:"uid"`
				} `json:"metadata"`
			} `json:"items"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
		}
		if json.Unmarshal(guard.raw, &page) != nil {
			return nil, errGoogleRunBootstrap
		}
		for _, item := range page.Items {
			if item.Metadata.Name == name {
				matches = append(matches, map[string]any{"metadata": map[string]any{"name": item.Metadata.Name, "uid": item.Metadata.UID}})
			}
		}
		next := page.Metadata.Continue
		if next == "" {
			break
		}
		if tokens[next] || len(next) > 4096 {
			return nil, errGoogleRunBootstrap
		}
		tokens[next] = true
		token = next
	}
	return json.Marshal(matches)
}

// runJobDescribe is `run jobs describe` with the job projection.
func (r *googleIdentityReader) runJobDescribe(ctx context.Context, target googleIdentityTarget, region, name string) ([]byte, error) {
	_, path := runJobPaths(target.Project, name)
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodGet && p == path && runPlainQuery(q)
	}}
	api, err := r.runJobsAPI(ctx, target, region, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := api.Namespaces.Jobs.Get("namespaces/" + target.Project + "/jobs/" + name).Context(ctx).Do(); err != nil || guard.raw == nil {
		return nil, errGoogleRunBootstrap
	}
	return gcloudProjection(guard.raw, runJobFormat, "metadata.generation", "spec.template.spec.template.spec.timeoutSeconds")
}

// runJobDocument is the job the CLI's create built from the fixed flags.
func runJobDocument(project string, spec RunJobSpec, nonce string) *runapi.Job {
	return &runapi.Job{
		ApiVersion: "run.googleapis.com/v1", Kind: "Job",
		Metadata: &runapi.ObjectMeta{Name: spec.Name, Namespace: project},
		Spec: &runapi.JobSpec{Template: &runapi.ExecutionTemplateSpec{
			Metadata: &runapi.ObjectMeta{Labels: map[string]string{runJobNonceLabel: nonce}},
			Spec:     &runapi.ExecutionSpec{TaskCount: 1, Parallelism: 1, Template: &runapi.TaskTemplateSpec{Spec: runTaskSpec(spec)}},
		}},
	}
}

func runTaskSpec(spec RunJobSpec) *runapi.TaskSpec {
	return &runapi.TaskSpec{
		Containers: []*runapi.Container{{
			Image: spec.ImageDigest, Command: []string{WipeJobCommand}, Args: append([]string(nil), spec.Args...),
			Resources: &runapi.ResourceRequirements{Limits: map[string]string{"cpu": spec.CPU, "memory": spec.Memory}},
		}},
		MaxRetries: 0, ServiceAccountName: spec.ServiceAccount, TimeoutSeconds: int64(spec.TaskTimeout / time.Second),
		ForceSendFields: []string{"MaxRetries"},
	}
}

func runJobNonce() (string, error) {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return "", errGoogleRunBootstrap
	}
	return hex.EncodeToString(raw), nil
}

// runJobReplacement applies the update flags to the job as read, as the
// CLI's update did: the same managed fields, a fresh nonce and no breakglass
// annotation. Every other field is sent back as read; the guard refuses the
// write if the generated client would drop one.
func runJobReplacement(current []byte, spec RunJobSpec, nonce string) (*runapi.Job, []byte, error) {
	var document map[string]any
	if json.Unmarshal(current, &document) != nil {
		return nil, nil, errGoogleRunBootstrap
	}
	object := func(parent map[string]any, key string) map[string]any {
		child, _ := parent[key].(map[string]any)
		if child == nil {
			child = map[string]any{}
			parent[key] = child
		}
		return child
	}
	metadata := object(document, "metadata")
	if annotations, ok := metadata["annotations"].(map[string]any); ok {
		delete(annotations, runJobBreakglass)
	}
	execution := object(object(document, "spec"), "template")
	object(object(execution, "metadata"), "labels")[runJobNonceLabel] = nonce
	executionSpec := object(execution, "spec")
	executionSpec["taskCount"], executionSpec["parallelism"] = 1, 1
	task := object(object(executionSpec, "template"), "spec")
	containers, _ := task["containers"].([]any)
	if len(containers) != 1 {
		return nil, nil, errGoogleRunBootstrap
	}
	container, _ := containers[0].(map[string]any)
	if container == nil {
		return nil, nil, errGoogleRunBootstrap
	}
	container["image"], container["command"], container["args"] = spec.ImageDigest, []string{WipeJobCommand}, append([]string{}, spec.Args...)
	object(object(container, "resources"), "limits")["cpu"] = spec.CPU
	object(object(container, "resources"), "limits")["memory"] = spec.Memory
	task["maxRetries"], task["serviceAccountName"] = 0, spec.ServiceAccount
	task["timeoutSeconds"] = strconv.FormatInt(int64(spec.TaskTimeout/time.Second), 10)
	expect, err := json.Marshal(document)
	if err != nil {
		return nil, nil, errGoogleRunBootstrap
	}
	var job runapi.Job
	if json.Unmarshal(expect, &job) != nil || job.Spec == nil || job.Spec.Template == nil || job.Spec.Template.Spec == nil ||
		job.Spec.Template.Spec.Template == nil || job.Spec.Template.Spec.Template.Spec == nil {
		return nil, nil, errGoogleRunBootstrap
	}
	job.Spec.Template.Spec.Template.Spec.ForceSendFields = append(job.Spec.Template.Spec.Template.Spec.ForceSendFields, "MaxRetries")
	return &job, expect, nil
}

// runJobWrite creates or replaces the job, then waits until the job reports
// Ready as the CLI's foreground create and update did.
func (r *googleIdentityReader) runJobWrite(ctx context.Context, target googleIdentityTarget, verb string, spec RunJobSpec) error {
	collection, path := runJobPaths(target.Project, spec.Name)
	nonce, err := runJobNonce()
	if err != nil {
		return err
	}
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		switch method {
		case http.MethodGet:
			return p == path && runPlainQuery(q)
		case http.MethodPost:
			return verb == "create" && p == collection && runPlainQuery(q)
		case http.MethodPut:
			return verb == "update" && p == path && runPlainQuery(q)
		}
		return false
	}}
	api, err := r.runJobsAPI(ctx, target, spec.Region, guard)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	name := "namespaces/" + target.Project + "/jobs/" + spec.Name
	switch verb {
	case "create":
		job := runJobDocument(target.Project, spec, nonce)
		// The generated encoder omits the zero retry count unless forced; the
		// intended body states it, so a dropped field fails the guard.
		guard.expect, err = runJobExpectedCreate(target.Project, spec, nonce)
		if err != nil {
			return err
		}
		noteProviderMutation("run")
		if _, err := api.Namespaces.Jobs.Create("namespaces/"+target.Project, job).Context(ctx).Do(); err != nil {
			return errGoogleRunBootstrap
		}
	case "update":
		if _, err := api.Namespaces.Jobs.Get(name).Context(ctx).Do(); err != nil || guard.raw == nil {
			return errGoogleRunBootstrap
		}
		job, expect, err := runJobReplacement(guard.raw, spec, nonce)
		if err != nil {
			return err
		}
		guard.expect = expect
		noteProviderMutation("run")
		if _, err := api.Namespaces.Jobs.ReplaceJob(name, job).Context(ctx).Do(); err != nil {
			return errGoogleRunBootstrap
		}
	default:
		return errGoogleRunBootstrap
	}
	for {
		if _, err := api.Namespaces.Jobs.Get(name).Context(ctx).Do(); err != nil || guard.raw == nil {
			return errGoogleRunBootstrap
		}
		switch runCondition(guard.raw, "Ready") {
		case "True":
			return nil
		case "False":
			return errGoogleRunBootstrap
		}
		if runBootstrapWait(ctx) != nil {
			return errGoogleRunBootstrap
		}
	}
}

// runJobExpectedCreate is the create body as the CLI's apitools encoder sent
// it: the job document with the zero retry count stated.
func runJobExpectedCreate(project string, spec RunJobSpec, nonce string) ([]byte, error) {
	document := map[string]any{
		"apiVersion": "run.googleapis.com/v1", "kind": "Job",
		"metadata": map[string]any{"name": spec.Name, "namespace": project},
		"spec": map[string]any{"template": map[string]any{
			"metadata": map[string]any{"labels": map[string]any{runJobNonceLabel: nonce}},
			"spec": map[string]any{"taskCount": 1, "parallelism": 1, "template": map[string]any{"spec": map[string]any{
				"containers": []any{map[string]any{
					"image": spec.ImageDigest, "command": []any{WipeJobCommand}, "args": spec.Args,
					"resources": map[string]any{"limits": map[string]any{"cpu": spec.CPU, "memory": spec.Memory}},
				}},
				"maxRetries": 0, "serviceAccountName": spec.ServiceAccount,
				"timeoutSeconds": strconv.FormatInt(int64(spec.TaskTimeout/time.Second), 10),
			}}},
		}},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, errGoogleRunBootstrap
	}
	return raw, nil
}

func runCondition(raw []byte, kind string) string {
	var document struct {
		Status struct {
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if json.Unmarshal(raw, &document) != nil {
		return ""
	}
	for _, condition := range document.Status.Conditions {
		if condition.Type == kind {
			return condition.Status
		}
	}
	return ""
}

func runBootstrapWait(ctx context.Context) error {
	timer := time.NewTimer(runBootstrapPollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// runJobExecute is `run jobs execute --wait`: one run request, then the
// execution is polled until it completes; a failed execution fails as the
// CLI's did. It returns the CLI's execution projection.
func (r *googleIdentityReader) runJobExecute(ctx context.Context, target googleIdentityTarget, region, name string) ([]byte, error) {
	_, path := runJobPaths(target.Project, name)
	executions := "/apis/run.googleapis.com/v1/namespaces/" + target.Project + "/executions/"
	guard := &googleRunGuardHTTP{expect: []byte(`{}`), allowed: func(method, p string, q url.Values) bool {
		switch method {
		case http.MethodPost:
			return p == path+":run" && runPlainQuery(q)
		case http.MethodGet:
			execution, ok := strings.CutPrefix(p, executions)
			return ok && runJobNamePattern.MatchString(execution) && runPlainQuery(q)
		}
		return false
	}}
	api, err := r.runJobsAPI(ctx, target, region, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	noteProviderMutation("run")
	started, err := api.Namespaces.Jobs.Run("namespaces/"+target.Project+"/jobs/"+name, &runapi.RunJobRequest{}).Context(ctx).Do()
	if err != nil || started == nil || started.Metadata == nil || !runJobNamePattern.MatchString(started.Metadata.Name) || started.Metadata.Namespace != target.Project && started.Metadata.Namespace != "" {
		return nil, errGoogleRunBootstrap
	}
	for {
		if _, err := api.Namespaces.Executions.Get("namespaces/" + target.Project + "/executions/" + started.Metadata.Name).Context(ctx).Do(); err != nil || guard.raw == nil {
			return nil, errGoogleRunBootstrap
		}
		switch runCondition(guard.raw, "Completed") {
		case "True":
			return gcloudProjection(guard.raw, runExecutionFormat, "metadata.generation")
		case "False":
			return nil, errGoogleRunBootstrap
		}
		if runBootstrapWait(ctx) != nil {
			return nil, errGoogleRunBootstrap
		}
	}
}

func (r *googleIdentityReader) schedulerAPI(ctx context.Context, target googleIdentityTarget, guard *googleRunGuardHTTP) (*cloudscheduler.Service, error) {
	guard.host = "cloudscheduler.googleapis.com"
	hc, logger, err := r.runBootstrapAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	api, err := cloudscheduler.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://cloudscheduler.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		r.closeIdle()
		return nil, errGoogleRunBootstrap
	}
	return api, nil
}

// schedulerIdentities is `scheduler jobs list --filter=name=FULL` with the
// identity projection over every page of the location.
func (r *googleIdentityReader) schedulerIdentities(ctx context.Context, target googleIdentityTarget, spec SchedulerJobSpec) ([]byte, error) {
	parent := "projects/" + target.Project + "/locations/" + spec.Region
	fullName := parent + "/jobs/" + spec.Name
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodGet && p == "/v1/"+parent+"/jobs" && runPlainQuery(q, "fields", "pageToken") && q.Get("fields") == schedulerIdentityProjection
	}}
	api, err := r.schedulerAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	matches, tokens, token := []map[string]string{}, map[string]bool{}, ""
	for {
		call := api.Projects.Locations.Jobs.List(parent).Fields(googleapi.Field(schedulerIdentityProjection)).Context(ctx)
		if token != "" {
			call = call.PageToken(token)
		}
		if _, err := call.Do(); err != nil || guard.raw == nil {
			return nil, errGoogleRunBootstrap
		}
		var page struct {
			Jobs []struct {
				Name string `json:"name"`
			} `json:"jobs"`
			NextPageToken string `json:"nextPageToken"`
		}
		if json.Unmarshal(guard.raw, &page) != nil {
			return nil, errGoogleRunBootstrap
		}
		for _, job := range page.Jobs {
			if job.Name == fullName {
				matches = append(matches, map[string]string{"name": job.Name})
			}
		}
		if page.NextPageToken == "" {
			break
		}
		if tokens[page.NextPageToken] || len(page.NextPageToken) > 4096 {
			return nil, errGoogleRunBootstrap
		}
		tokens[page.NextPageToken] = true
		token = page.NextPageToken
	}
	return json.Marshal(matches)
}

// schedulerDescribe is `scheduler jobs describe` with the scheduler
// projection.
func (r *googleIdentityReader) schedulerDescribe(ctx context.Context, target googleIdentityTarget, spec SchedulerJobSpec) ([]byte, error) {
	fullName := schedulerProviderID(target.Project, spec)
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodGet && p == "/v1/"+fullName && runPlainQuery(q)
	}}
	api, err := r.schedulerAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := api.Projects.Locations.Jobs.Get(fullName).Context(ctx).Do(); err != nil || guard.raw == nil {
		return nil, errGoogleRunBootstrap
	}
	return gcloudProjection(guard.raw, schedulerFormat)
}

// schedulerCreate is `scheduler jobs create http` with the fixed flags.
func (r *googleIdentityReader) schedulerCreate(ctx context.Context, target googleIdentityTarget, spec SchedulerJobSpec) error {
	parent := "projects/" + target.Project + "/locations/" + spec.Region
	deadline := strconv.FormatInt(int64(spec.AttemptDeadline/time.Second), 10) + "s"
	job := &cloudscheduler.Job{
		Name: parent + "/jobs/" + spec.Name, Schedule: WipeScheduleUTC, TimeZone: schedulerTimeZone, AttemptDeadline: deadline,
		RetryConfig: &cloudscheduler.RetryConfig{RetryCount: 0, ForceSendFields: []string{"RetryCount"}},
		HttpTarget: &cloudscheduler.HttpTarget{Uri: spec.TargetURI(target.Project), HttpMethod: schedulerHTTPMethod,
			OauthToken: &cloudscheduler.OAuthToken{ServiceAccountEmail: spec.ServiceAccount, Scope: CloudPlatformOAuthScope}},
	}
	expect, err := json.Marshal(map[string]any{
		"name": job.Name, "schedule": job.Schedule, "timeZone": job.TimeZone, "attemptDeadline": deadline,
		"retryConfig": map[string]any{"retryCount": 0},
		"httpTarget": map[string]any{"uri": job.HttpTarget.Uri, "httpMethod": schedulerHTTPMethod,
			"oauthToken": map[string]any{"serviceAccountEmail": spec.ServiceAccount, "scope": CloudPlatformOAuthScope}},
	})
	if err != nil {
		return errGoogleRunBootstrap
	}
	guard := &googleRunGuardHTTP{expect: expect, allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodPost && p == "/v1/"+parent+"/jobs" && runPlainQuery(q)
	}}
	api, err := r.schedulerAPI(ctx, target, guard)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	noteProviderMutation("scheduler")
	if _, err := api.Projects.Locations.Jobs.Create(parent, job).Context(ctx).Do(); err != nil {
		return errGoogleRunBootstrap
	}
	return nil
}
