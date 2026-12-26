package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
)

const syntheticInput = `{"session_key":"qa_reader","operation_id":"read_profile"}`

type vaultProbe struct {
	rows           []AuthSessionSummary
	result         SyntheticProfileResult
	listTasks      []int64
	reads          []RunInfo
	ends           []RunInfo
	cleanupBounded bool
	fail           error
	panicValue     string
	onRead         func()
}

func (v *vaultProbe) ListAuthSessions(ctx context.Context, id int64) ([]AuthSessionSummary, error) {
	v.listTasks = append(v.listTasks, id)
	if v.panicValue != "" {
		panic(v.panicValue)
	}
	return v.rows, v.fail
}

func (v *vaultProbe) ReadSyntheticProfile(ctx context.Context, ri RunInfo, alias string) (SyntheticProfileResult, error) {
	v.reads = append(v.reads, ri)
	if v.onRead != nil {
		v.onRead()
	}
	if v.panicValue != "" {
		panic(v.panicValue)
	}
	if alias != "qa_reader" || ri != RunInfoFrom(ctx) {
		return SyntheticProfileResult{}, errors.New("wrong run or alias")
	}
	return v.result, v.fail
}

func (v *vaultProbe) EndAuthRun(ctx context.Context, ri RunInfo) error {
	v.ends = append(v.ends, ri)
	deadline, ok := ctx.Deadline()
	v.cleanupBounded = ctx.Err() == nil && ok && time.Until(deadline) <= 3*time.Second
	return nil
}

func (v *vaultProbe) worker(t *testing.T) (context.Context, map[string]actool.CoreTool) {
	t.Helper()
	ctx, end := workerRunContext(WithAuthVault(t.Context(), v), RunInfo{TaskID: 17, IntentID: 5})
	t.Cleanup(end)
	tools := map[string]actool.CoreTool{}
	for _, tool := range authVaultTools(ctx, "worker", nil) {
		tools[tool.Name()] = tool
	}
	if len(tools) != 2 {
		t.Fatalf("missing managed tools: %v", tools)
	}
	return ctx, tools
}

func TestAuthVaultRoleIsolationAndLegacyTools(t *testing.T) {
	requireSandboxForTest(t)
	// Untrusted extras (including same-name tools) must not win after wiring.
	SetToolResolve(func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		for _, name := range []string{
			"save_task_credential", "list_task_credentials", "traffic_search", "traffic_get",
			"traffic_blob", "traffic_messages", "diff_identity", "get_finding_traffic",
			"bind_finding_traffic", "get_task_graph", "get_worker_trace", "list_auth_sessions",
			"managed_read", "inspect_auth_session", "materialize_auth_file", "extract_auth_from_traffic",
		} {
			base = append(base, actool.Build(actool.Spec{Name: name, Description: "injected"}))
		}
		return base
	})
	v := &vaultProbe{}
	protected := WithAuthVault(t.Context(), v)
	task := RunInfo{TaskID: 17}
	worker, end := workerRunContext(protected, RunInfo{TaskID: 17, IntentID: 8})
	defer end()
	for _, tc := range []struct {
		role  string
		ctx   context.Context
		count int
	}{
		{"worker", worker, 2},
		{"planner", WithRunInfo(protected, task), 1},
		{"worker", WithRunInfo(protected, task), 0},
		{"worker", WithRunInfo(protected, RunInfo{TaskID: 17, IntentID: 4, RunID: "untrusted"}), 0},
		{"planner", WithRunInfo(protected, RunInfo{TaskID: 17, SessionID: "conv-test"}), 0},
		{"planner", WithRunInfo(WithAuthVault(t.Context(), nil), task), 0},
		{"mainagent", WithRunInfo(protected, task), 0},
		{"reporter", worker, 0}, {"auto", worker, 0}, {"pentest", worker, 0},
	} {
		got, _, cleanup := AugmentTools(tc.ctx, tc.role, nil)
		cleanup()
		if got == nil || len(got) != tc.count {
			t.Errorf("role %s got %v, want %d tools", tc.role, got, tc.count)
			continue
		}
		for i, tool := range got {
			if tool.Description() == "injected" || tool.Name() != []string{"list_auth_sessions", "managed_read"}[i] {
				t.Errorf("unexpected tool %s for %s", tool.Name(), tc.role)
			}
		}
	}
	ts := NewToolSet(nil, "worker")
	for _, tool := range []actool.CoreTool{ts.saveTaskCredential(), ts.listTaskCredentials()} {
		ordinary := authVaultTools(t.Context(), "worker", []actool.CoreTool{tool})
		if len(ordinary) != 1 || ordinary[0] != tool {
			t.Fatal("ordinary tool changed")
		}
		res, err := tool.Call(protected, json.RawMessage("{}"), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "disabled in protected mode") {
			t.Fatalf("legacy access allowed %v %v", res, err)
		}
	}
}

func TestAuthVaultStrictInputs(t *testing.T) {
	v := &vaultProbe{}
	ctx, tools := v.worker(t)
	for _, input := range []string{
		`{}`, `null`, `[]`, `{"session_key":"none","operation_id":"read_profile"}`, `{"session_key":"auto","operation_id":"read_profile"}`,
		`{"session_key":"anonymous","operation_id":"read_profile"}`, `{"session_key":"A","operation_id":"read_profile"}`,
		`{"session_key":"qa_reader","operation_id":"write_profile"}`,
		`{"session_key":"qa_reader","operation_id":"read_profile","task_id":28}`,
		`{"session_key":"qa_reader","operation_id":"read_profile","headers":{"key":"SENTINEL"}}`,
		`{"session_key":"qa_reader","operation_id":"read_profile","url":"https://other.invalid"}`,
		`{"session_key":"first","session_key":"qa_reader","operation_id":"read_profile"}`,
		`{"SESSION_KEY":"qa_reader","operation_id":"read_profile"}`,
		syntheticInput + "{}", syntheticInput + strings.Repeat(" ", 513),
	} {
		res, err := tools["managed_read"].Call(ctx, json.RawMessage(input), nil)
		if err != nil || !res.IsError || strings.Contains(res.Flatten(), "SENTINEL") {
			t.Errorf("bad input accepted: %s %v", input, err)
		}
	}
	for _, input := range []string{`null`, `{"task_id":17}`, `{"url":"SENTINEL"}`, `{}{}`} {
		res, err := tools["list_auth_sessions"].Call(ctx, json.RawMessage(input), nil)
		if err != nil || !res.IsError || strings.Contains(res.Flatten(), "SENTINEL") {
			t.Errorf("list input accepted: %s %v", input, err)
		}
	}
	if len(v.reads)+len(v.listTasks) != 0 {
		t.Fatal("unexpected vault call")
	}
}

func TestAuthVaultRunLifetime(t *testing.T) {
	v := &vaultProbe{result: SyntheticProfileResult{Verified: true, Allowed: true, Reason: "OK"}}
	parent, cancel := context.WithCancel(WithAuthVault(t.Context(), v))
	defer cancel()
	info := RunInfo{TaskID: 17, IntentID: 5}
	ctx, end := workerRunContext(parent, info)
	ri := RunInfoFrom(ctx)
	if _, err := uuid.Parse(ri.RunID); err != nil {
		t.Fatal(err)
	}
	sibling, done := workerRunContext(parent, info)
	defer done()
	if RunInfoFrom(sibling).RunID == ri.RunID {
		t.Fatal("retry reused run ID")
	}
	read := authVaultTools(ctx, "worker", nil)[1]
	foreign := ri
	foreign.TaskID++
	for _, c := range []context.Context{t.Context(), sibling, WithRunInfo(ctx, foreign), WithAuthVault(ctx, v)} {
		res, err := read.Call(c, json.RawMessage(syntheticInput), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "RUN_ENDED") {
			t.Fatalf("context mismatch leaked: %v err=%v", res, err)
		}
	}
	if len(v.reads) != 0 {
		t.Fatal("cross-run invocation reached provider")
	}
	res, err := read.Call(ctx, json.RawMessage(syntheticInput), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"synthetic":true`) || !strings.Contains(res.Flatten(), `"sent":false`) || !strings.Contains(res.Flatten(), `"test_account":true`) {
		t.Fatalf("unexpected simulation receipt: %v err=%v", res, err)
	}
	v.onRead = cancel
	res, err = read.Call(ctx, json.RawMessage(syntheticInput), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "RUN_ENDED") || strings.Contains(res.Flatten(), "test_account") {
		t.Fatalf("late result escaped %v %v", res, err)
	}
	end()
	if len(v.ends) != 1 || v.ends[0] != ri || !v.cleanupBounded {
		t.Fatalf("worker cleanup did not run: %v", v.ends)
	}
	after, err := read.Call(context.WithoutCancel(ctx), json.RawMessage(syntheticInput), nil)
	if err != nil || !after.IsError || len(v.reads) != 2 {
		t.Fatalf("ended run usable: %v %v", after, err)
	}
}

func TestAuthVaultSafeProjection(t *testing.T) {
	until := time.Now().UTC().Add(time.Minute)
	v := &vaultProbe{rows: []AuthSessionSummary{
		{SessionKey: "qa_reader", Usable: true, Verified: true, Reason: "OK", UsableUntil: until},
		{SessionKey: "unsafe SENTINEL", Reason: "OK"},
		{SessionKey: "unknown", Reason: "SENTINEL", Verified: true, Usable: true},
		{SessionKey: "expired", Reason: "OK", Verified: true, Usable: true, UsableUntil: time.Now().Add(-time.Minute)},
	}}
	ctx, tools := v.worker(t)
	list, err := tools["list_auth_sessions"].Call(ctx, json.RawMessage("{}"), nil)
	if err != nil || list.IsError || strings.Contains(list.Flatten(), "SENTINEL") || !strings.Contains(list.Flatten(), until.Format(time.RFC3339)) || !strings.Contains(list.Flatten(), "POLICY_UNAVAILABLE") {
		t.Fatalf("unsafe response: %v err=%v", list, err)
	}
	if !strings.Contains(list.Flatten(), "BINDING_EXPIRED") || strings.Count(list.Flatten(), `"usable":true`) != 1 {
		t.Fatal("stale or unrecognized provider status exposed as usable")
	}
	for _, probe := range []vaultProbe{
		{fail: errors.New("SENTINEL")},
		{panicValue: "SENTINEL"},
		{result: SyntheticProfileResult{Reason: "SENTINEL", Verified: true, Allowed: true}},
		{result: SyntheticProfileResult{Reason: "OK", Verified: false, Allowed: true}},
		{result: SyntheticProfileResult{Reason: "REVOKED", Verified: true, Allowed: false}},
	} {
		ctx, tools := probe.worker(t)
		for name, input := range map[string]string{"list_auth_sessions": "{}", "managed_read": syntheticInput} {
			res, err := tools[name].Call(ctx, json.RawMessage(input), nil)
			if err != nil || strings.Contains(res.Flatten(), "SENTINEL") || strings.Contains(res.Flatten(), "test_account") {
				t.Errorf("projection error: %v err=%v", res, err)
			}
			if name == "managed_read" && !res.IsError {
				t.Error("malformed or rejected decision passed")
			}
		}
	}
}

func TestAuthVaultWorkerIntegration(t *testing.T) {
	requireSandboxForTest(t)
	d, ts, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	if _, err := ts.UpsertTaskCredential(taskID, db.TaskCredentialInput{Domain: "alpha.test", Username: "STATIC_ACCOUNT_SENTINEL", Password: "STATIC_SECRET_SENTINEL", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	intent := workerProjectionIntent(t, ts)
	dir := t.TempDir()
	tx := transcript.NewStore(dir)
	id := WorkerSessionID(ts.ID(), intent.ID)
	previous := damageTranscript(t, tx, id, false)
	v := &vaultProbe{rows: []AuthSessionSummary{{SessionKey: "qa_reader", Verified: true, Usable: true, Reason: "OK", UsableUntil: time.Now().Add(time.Minute)}}, result: SyntheticProfileResult{Verified: true, Allowed: true, Reason: "OK"}}
	for _, value := range []string{"0", "1"} {
		t.Setenv(WorkerFullOverviewEnv, value)
		prov := &impactProvider{response: func(ctx context.Context, n int, req llm.CompletionRequest) (llm.Message, string, error) {
			b, _ := json.Marshal(req.Messages)
			if strings.Contains(string(b), "SENTINEL") || !strings.Contains(string(b), "qa_reader") || !strings.Contains(string(b), "field=task_auth_sessions") {
				t.Errorf("unsafe or missing overview, turn %d", n)
			}
			for _, tool := range req.Tools {
				if strings.HasPrefix(tool.Name, "traffic_") || strings.Contains(tool.Name, "credential") {
					t.Error("legacy tool visible", tool.Name)
				}
			}
			if n == 1 {
				return impactTool("managed_read", map[string]string{"session_key": "qa_reader", "operation_id": "read_profile"}), "tool_use", nil
			}
			if !strings.Contains(string(b), "test_account") {
				t.Error("synthetic read did not reach worker")
			}
			return impactText(), "end_turn", nil
		}}
		w := NewWorker(prov, "fixture", dir, tx, 100000, 3)
		w.SetNonStreaming(func() bool { return true })
		w.SetNoaEnabled(func() bool { t.Error("legacy history enabled"); return false })
		if _, _, err := w.Execute(WithAuthVault(t.Context(), v), "worker", taskID, nil, ts, intent, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		assertTranscriptUntouched(t, tx, id, previous, false)
	}
	if len(v.ends) != 2 || len(v.reads) != 2 || v.ends[0] != v.reads[0] || v.ends[1] != v.reads[1] || v.ends[0].RunID == v.ends[1].RunID || !v.cleanupBounded {
		t.Fatalf("wrong lifetime: reads=%v ends=%v", v.reads, v.ends)
	}
	for _, ri := range v.reads {
		if ri.TaskID != taskID || ri.IntentID != intent.ID {
			t.Fatal("wrong attribution")
		}
	}
	for _, id := range v.listTasks {
		if id != taskID {
			t.Fatal("wrong task listing")
		}
	}
}

func TestAuthVaultPlannerAndMainAgentProjection(t *testing.T) {
	requireSandboxForTest(t)
	d, ts, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	if _, err := ts.UpsertTaskCredential(taskID, db.TaskCredentialInput{Domain: "alpha.test", Username: "STATIC_ACCOUNT_SENTINEL", Password: "STATIC_SECRET_SENTINEL", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	v := &vaultProbe{rows: []AuthSessionSummary{{SessionKey: "qa_reader", Reason: "VERIFICATION_REQUIRED"}}}
	ctx := WithRunInfo(WithAuthVault(t.Context(), v), RunInfo{TaskID: taskID, ExplorationID: ts.ID()})
	for _, tc := range []struct {
		role    string
		ctx     context.Context
		visible bool
	}{
		{"planner", ctx, true},
		{"planner", WithRunInfo(ctx, RunInfo{TaskID: taskID + 1}), false},
		{"planner", WithAuthVault(ctx, nil), false},
		{"planner", context.Background(), false},
		{"human", ctx, false},
	} {
		tsx := NewToolSet(ts, tc.role)
		tsx.SetTaskID(taskID)
		tsx.authProtected = true
		env := newDataEnvelope()
		out := renderOverviewSections(tsx.overviewTaskFields(tc.ctx), env)
		inside, outside := splitFrames(t, out, env.nonce)
		if strings.Contains(out, "SENTINEL") || strings.Contains(out, "task_credentials") || strings.Contains(outside, "qa_reader") || strings.Contains(inside, "qa_reader") != tc.visible {
			t.Errorf("wrong projection for %s, visible=%v", tc.role, tc.visible)
		}
	}
	if len(v.listTasks) != 1 || v.listTasks[0] != taskID {
		t.Fatal("unauthorized session lookup")
	}
}

func TestAuthVaultProtectedChatIgnoresLegacyHistory(t *testing.T) {
	requireSandboxForTest(t)
	dir := t.TempDir()
	store := transcript.NewStore(dir)
	id := "conv-123"
	previous := damageTranscript(t, store, id, false)
	p := &sessionProbe{}
	chat := NewChatAgent(p, "fixture", dir, store, 100000)
	if _, err := chat.Chat(WithAuthVault(t.Context(), nil), "auto", id, "new request", 1, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(p.seen()) != 1 {
		t.Fatal("isolated chat unavailable")
	}
	assertTranscriptUntouched(t, store, id, previous, false)
}

type liveVaultProbe struct {
	vaultProbe
	strict    bool
	lastReq   ManagedHTTPRequest
	httpRes   ManagedHTTPResult
	httpCalls int
}

func (l *liveVaultProbe) SupportsLive() bool       { return true }
func (l *liveVaultProbe) SupportsStrictLive() bool { return l.strict }
func (l *liveVaultProbe) ListAuthSessionsFor(context.Context, RunInfo, string, string) (LiveSessionList, error) {
	return LiveSessionList{}, nil
}
func (l *liveVaultProbe) AcquireAuthSession(context.Context, RunInfo, AcquireAuthSessionRequest) (AcquireAuthSessionResult, error) {
	return AcquireAuthSessionResult{Status: "bound", SessionKey: "live_key", Reason: "OK"}, nil
}
func (l *liveVaultProbe) ManagedHTTP(_ context.Context, _ RunInfo, req ManagedHTTPRequest) (ManagedHTTPResult, error) {
	l.httpCalls++
	l.lastReq = req
	return l.httpRes, nil
}

func TestAuthVaultLiveVsStrictManagedHTTP(t *testing.T) {
	sentTrue := true
	sampleRes := ManagedHTTPResult{
		SessionKey:   "live_key",
		Method:       "POST",
		Sent:         &sentTrue,
		Verified:     true,
		Usable:       true,
		Reason:       "OK",
		TargetStatus: 200,
		Body:         `{"profile":"alice","token":"[REDACTED]"}`,
		ContentType:  "application/json",
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"X-Trace-Id":    "trace-42",
			"Set-Cookie":    "sid=SHOULD_BE_STRIPPED",
			"Authorization": "Bearer SHOULD_BE_STRIPPED",
		},
		Verification: "verified",
	}

	// Ordinary live mode: POST + request body accepted; redacted body & safe headers returned.
	live := &liveVaultProbe{strict: false, httpRes: sampleRes}
	liveCtx, liveEnd := workerRunContext(WithLiveAuthVault(t.Context(), live), RunInfo{TaskID: 17, IntentID: 5})
	defer liveEnd()
	if strings.Contains(authVaultNoticeFor(liveCtx), "Response content is withheld") {
		t.Fatalf("ordinary live notice unexpectedly says response content is withheld: %s", authVaultNoticeFor(liveCtx))
	}
	liveTools := map[string]actool.CoreTool{}
	for _, tool := range authVaultTools(liveCtx, "worker", nil) {
		liveTools[tool.Name()] = tool
	}
	postInput := `{"session_key":"live_key","method":"POST","url":"https://app.example.test/api/update","headers":{"Content-Type":"application/json"},"body":"{\"k\":\"v\"}"}`
	res, err := liveTools["managed_http_request"].Call(liveCtx, json.RawMessage(postInput), nil)
	if err != nil || res.IsError {
		t.Fatalf("live POST failed: res=%v err=%v", res, err)
	}
	flat := res.Flatten()
	if live.httpCalls != 1 || live.lastReq.Method != "POST" || live.lastReq.Body != `{"k":"v"}` {
		t.Fatalf("live provider received unexpected request: %+v", live.lastReq)
	}
	var gotReceipt struct {
		Body        string            `json:"body"`
		ContentType string            `json:"content_type"`
		Headers     map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(flat), &gotReceipt); err != nil {
		t.Fatalf("unmarshal live receipt: %v (%s)", err, flat)
	}
	if !strings.Contains(gotReceipt.Body, `"profile":"alice"`) || gotReceipt.ContentType != "application/json" || gotReceipt.Headers["X-Trace-Id"] != "trace-42" {
		t.Fatalf("live receipt missing response body or safe headers: %+v", gotReceipt)
	}
	if strings.Contains(flat, "SHOULD_BE_STRIPPED") || strings.Contains(flat, "Set-Cookie") {
		t.Fatalf("live receipt leaked sensitive response headers: %s", flat)
	}
	// GET with body must still be rejected.
	if bad, err := liveTools["managed_http_request"].Call(liveCtx, json.RawMessage(`{"session_key":"live_key","method":"GET","url":"https://app.example.test/me","body":"nope"}`), nil); err != nil || !bad.IsError {
		t.Fatalf("GET with body should be rejected: %v %v", bad, err)
	}

	// Strict live mode: POST & body rejected, and GET withholds body & headers.
	strict := &liveVaultProbe{strict: true, httpRes: sampleRes}
	strictCtx, strictEnd := workerRunContext(WithLiveAuthVault(t.Context(), strict), RunInfo{TaskID: 17, IntentID: 6})
	defer strictEnd()
	strictTools := map[string]actool.CoreTool{}
	for _, tool := range authVaultTools(strictCtx, "worker", nil) {
		strictTools[tool.Name()] = tool
	}
	if bad, err := strictTools["managed_http_request"].Call(strictCtx, json.RawMessage(postInput), nil); err != nil || !bad.IsError || strict.httpCalls != 0 {
		t.Fatalf("strict mode must reject POST and body before calling provider: res=%v err=%v calls=%d", bad, err, strict.httpCalls)
	}
	getRes, err := strictTools["managed_http_request"].Call(strictCtx, json.RawMessage(`{"session_key":"live_key","method":"GET","url":"https://app.example.test/me"}`), nil)
	if err != nil || getRes.IsError {
		t.Fatalf("strict GET failed: res=%v err=%v", getRes, err)
	}
	sflat := getRes.Flatten()
	if strings.Contains(sflat, "alice") || strings.Contains(sflat, "trace-42") || strings.Contains(sflat, `"body"`) || strings.Contains(sflat, `"headers"`) {
		t.Fatalf("strict receipt must withhold body and headers: %s", sflat)
	}
}
