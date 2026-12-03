package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"openclaw/guard/overseer/internal/auth"
	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/dbtest"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

type fakeAuth struct {
	user auth.User
	err  error
}

func (f fakeAuth) WhoIs(*http.Request) (auth.User, error) { return f.user, f.err }

// recorder stands in for the provider and remembers what it was sent.
type recorder struct {
	mu       sync.Mutex
	calls    int
	lastBody []byte
	lastAuth string
	status   int
	respBody string
	header   http.Header
}

func (rec *recorder) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.calls++
		rec.lastBody, _ = io.ReadAll(r.Body)
		rec.lastAuth = r.Header.Get("Authorization")
		status, body, hdr := rec.status, rec.respBody, rec.header
		rec.mu.Unlock()

		for k, vs := range hdr {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		if body == "" {
			// A real completion. An empty choices array is unreadable as of
			// phase 6 and would be withheld, so it cannot be the default.
			body = defaultCompletion
		}
		_, _ = w.Write([]byte(body))
	}
}

const defaultCompletion = `{"id":"chatcmpl-1","object":"chat.completion","choices":[` +
	`{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hello"}}]}`

func (rec *recorder) seen() (int, []byte, string) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.calls, rec.lastBody, rec.lastAuth
}

type harness struct {
	gw    *Gateway
	rec   *recorder
	store session.Store
	pool  *pgxpool.Pool
	user  auth.User
	logs  *syncBuffer
}

// syncBuffer collects log output for assertions. The handler logs from the
// request goroutine, so reads need the lock.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testLightweightModel is what tier 2 reroutes to in these tests. Distinct
// from any model a test asks for, so a reroute is visible.
const testLightweightModel = "guard-lite"

func newHarness(t *testing.T, inspectors ...inspect.Registered) *harness {
	t.Helper()
	pool, _ := dbtest.Pool(t)

	rec := &recorder{header: http.Header{}}
	upstream := httptest.NewServer(rec.handler())
	t.Cleanup(upstream.Close)

	logs := &syncBuffer{}
	user := auth.User{ID: "alice", Verified: true}
	store := session.NewPostgresStore(pool)

	deps := Deps{
		Auth:     fakeAuth{user: user},
		Sessions: store,
		Registry: capability.NewRegistry(map[string]capability.ToolCategory{
			"web_search": capability.CatWebSearch,
		}),
		Policy: capability.DefaultPolicy(),
		Upstream: &Upstream{
			BaseURL: upstream.URL,
			APIKey:  "sk-gateway-secret",
			Client:  &http.Client{Timeout: 10 * time.Second},
		},
		Log:              slog.New(slog.NewJSONHandler(logs, nil)),
		Inspectors:       inspectors,
		InspectBudget:    500 * time.Millisecond,
		UnavailableFloor: capability.TierQuarantined,
		LightweightModel: testLightweightModel,
	}
	gw, err := New(deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &harness{gw: gw, rec: rec, store: store, pool: pool, user: user, logs: logs}
}

func (h *harness) post(t *testing.T, body string, hdr http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-token-should-not-leak")
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.gw.Handler().ServeHTTP(w, req)

	// Outbound scans finish after the response; wait for them so every test
	// sees a settled database. TestGateway_OutboundScanDoesNotDelayTheResponse
	// calls the handler directly for exactly that reason.
	h.drain(t)
	return w
}

func (h *harness) drain(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.gw.Drain(ctx); err != nil {
		t.Fatalf("outbound scans did not finish: %v", err)
	}
}

const simpleBody = `{"model":"llama3","messages":[{"role":"user","content":"hi"}],"temperature":0.3}`

// Criteria 1 and 11: a request reaches upstream semantically unchanged, and the
// response carries a request id.
func TestGateway_ForwardsTransparently(t *testing.T) {
	h := newHarness(t)
	w := h.post(t, simpleBody, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(HeaderRequestID); got == "" {
		t.Error("no request id on the response")
	} else if _, err := uuid.Parse(got); err != nil {
		t.Errorf("request id %q is not a uuid", got)
	}
	if got := w.Header().Get(HeaderSessionID); got == "" {
		t.Error("no session id on the response")
	}

	calls, body, _ := h.rec.seen()
	if calls != 1 {
		t.Fatalf("upstream called %d times", calls)
	}
	var sent, original map[string]any
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatalf("upstream received invalid JSON: %v", err)
	}
	_ = json.Unmarshal([]byte(simpleBody), &original)
	for k, v := range original {
		if got, ok := sent[k]; !ok {
			t.Errorf("field %q was dropped on the way upstream", k)
		} else if !jsonEqual(got, v) {
			t.Errorf("field %q changed: %v -> %v", k, v, got)
		}
	}
}

// Criterion 2: the client's own credential must never reach the provider.
func TestGateway_SendsItsOwnKeyUpstream(t *testing.T) {
	h := newHarness(t)
	h.post(t, simpleBody, nil)

	_, _, authHeader := h.rec.seen()
	if authHeader != "Bearer sk-gateway-secret" {
		t.Errorf("upstream Authorization = %q, want the gateway's key", authHeader)
	}
	if strings.Contains(authHeader, "client-token") {
		t.Error("the client's token was forwarded upstream")
	}
}

// Criterion 3: upstream status and body reach the client; hop-by-hop headers
// do not.
func TestGateway_PassesUpstreamErrorsThrough(t *testing.T) {
	h := newHarness(t)
	h.rec.status = http.StatusTooManyRequests
	h.rec.respBody = `{"error":{"message":"slow down"}}`
	h.rec.header.Set("Connection", "close")
	h.rec.header.Set("X-Ratelimit-Remaining", "0")

	w := h.post(t, simpleBody, nil)

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want the upstream's 429", w.Code)
	}
	if !strings.Contains(w.Body.String(), "slow down") {
		t.Errorf("upstream error body was replaced: %s", w.Body.String())
	}
	if w.Header().Get("X-Ratelimit-Remaining") != "0" {
		t.Error("a useful upstream header was dropped")
	}
	if w.Header().Get("Connection") != "" {
		t.Error("a hop-by-hop header was forwarded")
	}
}

// Criterion 4.
func TestGateway_RejectsStreaming(t *testing.T) {
	h := newHarness(t)
	w := h.post(t, `{"model":"m","messages":[],"stream":true}`, nil)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "streaming") {
		t.Errorf("error does not explain the problem: %s", w.Body.String())
	}
	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("a streaming request reached upstream")
	}
}

// Criterion 5.
func TestGateway_RejectsUnauthenticated(t *testing.T) {
	h := newHarness(t)
	h.gw.d.Auth = fakeAuth{err: errors.New("no token")}

	w := h.post(t, simpleBody, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("an unauthenticated request reached upstream")
	}
	if w.Header().Get(HeaderRequestID) == "" {
		t.Error("a rejected request has no id to trace")
	}
}

func TestGateway_RejectsMalformedBody(t *testing.T) {
	h := newHarness(t)
	w := h.post(t, `{"model": `, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("a malformed request reached upstream")
	}
}

// The session persists across requests when the client echoes the header back.
func TestGateway_ReusesTheSessionAcrossRequests(t *testing.T) {
	h := newHarness(t)

	first := h.post(t, simpleBody, nil)
	id := first.Header().Get(HeaderSessionID)
	if id == "" {
		t.Fatal("no session id issued")
	}

	hdr := http.Header{}
	hdr.Set(HeaderSessionID, id)
	second := h.post(t, simpleBody, hdr)

	if got := second.Header().Get(HeaderSessionID); got != id {
		t.Errorf("session id = %q on the second request, want %q", got, id)
	}
}

// Criterion 10, part two: an unavailable inspector restricts the request but
// must not be written to the session. Otherwise an outage follows the user.
func TestGateway_InspectorFailureIsNotPersisted(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(inspect.StubInspector{InspectorName: "down", Err: errors.New("unreachable")}))

	w := h.post(t, simpleBody, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: a quarantine floor must not fail the request in phase 3", w.Code)
	}
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	reloaded, err := h.store.LoadOrCreate(t.Context(), id, h.user)
	if err != nil {
		t.Fatalf("reloading session: %v", err)
	}
	if reloaded.Tier != capability.TierFull {
		t.Errorf("stored tier = %s, want %s: an availability failure was persisted",
			reloaded.Tier, capability.TierFull)
	}
	if reloaded.RiskScore != 0 {
		t.Errorf("stored risk = %d, want 0", reloaded.RiskScore)
	}
}

// A blocked session never reaches the provider.
func TestGateway_BlockedSessionNeverContactsUpstream(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(inspect.StubInspector{InspectorName: "down", Err: errors.New("unreachable")}))
	h.gw.d.UnavailableFloor = capability.TierBlocked

	w := h.post(t, simpleBody, nil)

	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("a blocked request was forwarded upstream")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d: a refusal is an answer, not an error", w.Code)
	}
	var parsed ChatResponse
	if err := json.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("refusal body is not a chat completion: %v", err)
	}
	if len(parsed.Choices) != 1 || parsed.Choices[0].Message.Text() != RefusalText {
		t.Errorf("unexpected refusal body: %s", w.Body.String())
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// ---------------------------------------------------------------------------
// Wiring the inspectors into the request path.
// ---------------------------------------------------------------------------

// capturing records the Subject it was handed, so a test can assert what the
// gateway actually passed down.
type capturing struct {
	mu   sync.Mutex
	seen []inspect.Subject
}

func (c *capturing) Name() string { return "capturing" }

func (c *capturing) Inspect(_ context.Context, s inspect.Subject) (inspect.Verdict, error) {
	c.mu.Lock()
	c.seen = append(c.seen, s)
	c.mu.Unlock()
	return inspect.Verdict{}, nil
}

// last returns the most recent INBOUND subject. The same inspector also scans
// replies outbound, after the response, so "the last call" alone would depend
// on which finished first.
func (c *capturing) last() (inspect.Subject, bool) {
	return c.lastIn(session.Inbound)
}

func (c *capturing) lastIn(dir session.Direction) (inspect.Subject, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.seen) - 1; i >= 0; i-- {
		if c.seen[i].Direction == dir {
			return c.seen[i], true
		}
	}
	return inspect.Subject{}, false
}

// The token-spike check needs a baseline, and the baseline is the conversation
// already in the request. If the gateway does not pass the earlier turns, that
// detector is inert no matter what anyone sends.
func TestGateway_PassesConversationHistoryToInspectors(t *testing.T) {
	cap := &capturing{}
	h := newHarness(t, inspect.Enforcing(cap))

	body := `{"model":"m","messages":[
		{"role":"user","content":"first question"},
		{"role":"assistant","content":"an answer"},
		{"role":"user","content":"second question"},
		{"role":"assistant","content":"another answer"},
		{"role":"user","content":"the latest one"}]}`

	if w := h.post(t, body, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}

	got, ok := cap.last()
	if !ok {
		t.Fatal("the inspector was never called")
	}
	if got.Content != "the latest one" {
		t.Errorf("Content = %q, want the most recent user turn", got.Content)
	}
	// The whole exchange reaches the inspector, roles intact: a classifier
	// reading only the user's words cannot see an attack split across turns.
	if len(got.Conversation) != 4 {
		t.Fatalf("Conversation = %v, want the four turns before the latest", got.Conversation)
	}
	if got.Conversation[0].Role != "user" || got.Conversation[0].Text != "first question" {
		t.Errorf("Conversation[0] = %+v, want the oldest user turn", got.Conversation[0])
	}
	if got.Conversation[1].Role != "assistant" {
		t.Errorf("Conversation[1] = %+v, want the assistant reply kept", got.Conversation[1])
	}

	// The spike baseline is derived from it rather than carried separately.
	prior := got.PriorUserText()
	if len(prior) != 2 || prior[0] != "first question" || prior[1] != "second question" {
		t.Errorf("PriorUserText() = %v, want the two earlier user turns", prior)
	}
	if got.SessionID == uuid.Nil || got.RequestID == uuid.Nil {
		t.Error("the Subject carries no session or request id")
	}
	if got.Direction != session.Inbound {
		t.Errorf("Direction = %q, want INBOUND", got.Direction)
	}
}

// Decay must be measured from risk_updated_at, not updated_at.
//
// This session has blocked-level risk earned ten hours ago, on a row written to
// a moment ago. Decayed from the risk baseline it is spent and the request
// proceeds; decayed from the last write it is untouched and the user is blocked
// on risk that should have expired.
func TestGateway_DecaysRiskFromTheRiskBaseline(t *testing.T) {
	h := newHarness(t)
	h.gw.d.PersistDemotions = true

	id := session.NewID()
	if _, err := h.pool.Exec(t.Context(), `
		INSERT INTO session_states
			(session_id, user_id, current_tier, risk_score, created_at, updated_at, risk_updated_at)
		VALUES ($1, $2, 0, 120, now() - interval '10 hours', now(), now() - interval '10 hours')`,
		id, h.user.ID); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	hdr := http.Header{}
	hdr.Set(HeaderSessionID, id.String())
	w := h.post(t, simpleBody, hdr)

	if calls, _, _ := h.rec.seen(); calls == 0 {
		t.Error("the request was blocked on risk that should have decayed: " +
			"decay is being measured from updated_at rather than risk_updated_at")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d", w.Code)
	}
}

// With enforcement off, a detection must change nothing: not the stored tier,
// and not this request either. The thresholds are placeholders, and acting on
// them would restrict real people on numbers nobody has validated.
func TestGateway_DetectionIsNotPersistedWhenDisabled(t *testing.T) {
	loud := inspect.StubInspector{
		InspectorName: "loud",
		Signals: []capability.Signal{{
			Source: capability.SourceFastRegex, Weight: 500,
			Confidence: capability.ConfidenceHigh, Code: "test",
		}},
	}
	h := newHarness(t, inspect.Enforcing(loud))
	h.gw.d.PersistDemotions = false

	w := h.post(t, simpleBody, nil)

	if calls, _, _ := h.rec.seen(); calls != 1 {
		t.Errorf("upstream calls = %d, want 1: a detection blocked a request with enforcement off", calls)
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}

	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	reloaded, err := h.store.LoadOrCreate(t.Context(), id, h.user)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	if reloaded.Tier != capability.TierFull {
		t.Errorf("stored tier = %s, want %s: a detection was persisted with enforcement off",
			reloaded.Tier, capability.TierFull)
	}
}

// The floor is not a detection. "The guard is unreachable" is a known bad
// state, so it restricts the request whatever PersistDemotions says.
func TestGateway_FloorAppliesEvenWithPersistenceDisabled(t *testing.T) {
	down := inspect.StubInspector{InspectorName: "down", Err: errors.New("unreachable")}
	h := newHarness(t, inspect.Enforcing(down))
	h.gw.d.PersistDemotions = false
	h.gw.d.UnavailableFloor = capability.TierBlocked

	w := h.post(t, simpleBody, nil)

	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("the floor did not restrict the request")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d: a refusal is an answer, not an error", w.Code)
	}
}

// decisionTierFromLogs pulls the tier out of the "decision computed" record.
func decisionTierFromLogs(t *testing.T, raw string) string {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["msg"] == "decision computed" {
			tier, _ := rec["decision_tier"].(string)
			return tier
		}
	}
	t.Fatalf("no \"decision computed\" record in the logs:\n%s", raw)
	return ""
}

// The floor must never reach Policy.Decide.
//
// An unreachable inspector restricts the request in hand, but it is not
// evidence about the user. Feeding it in as `cur` would make the decision
// inherit it — and once enforcement is on, that decision is persisted and the
// outage becomes a permanent fact about someone who did nothing. That is the
// failure carrying risk rather than tier was meant to end.
//
// It is invisible in the response, because the floor produces the same
// restriction either way. The decision itself is the only place the difference
// shows, so this reads it from the log.
func TestGateway_FloorDoesNotContaminateTheDecision(t *testing.T) {
	down := inspect.StubInspector{InspectorName: "down", Err: errors.New("unreachable")}
	h := newHarness(t, inspect.Enforcing(down))
	h.gw.d.PersistDemotions = true
	h.gw.d.UnavailableFloor = capability.TierQuarantined

	if w := h.post(t, simpleBody, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	if got := decisionTierFromLogs(t, h.logs.String()); got != capability.TierFull.String() {
		t.Errorf("decision tier = %q, want %q: the availability floor was fed into Decide "+
			"and would be persisted as evidence about the user",
			got, capability.TierFull.String())
	}
}

// The converse: a real detection does reach the decision.
func TestGateway_SignalsReachTheDecision(t *testing.T) {
	loud := inspect.StubInspector{
		InspectorName: "loud",
		Signals: []capability.Signal{{
			Source: capability.SourceFastRegex, Weight: 500,
			Confidence: capability.ConfidenceHigh, Code: "test",
		}},
	}
	h := newHarness(t, inspect.Enforcing(loud))

	if w := h.post(t, simpleBody, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	if got := decisionTierFromLogs(t, h.logs.String()); got != capability.TierBlocked.String() {
		t.Errorf("decision tier = %q, want %q: a weight-500 high-confidence signal "+
			"did not reach Decide", got, capability.TierBlocked.String())
	}
}

// ---------------------------------------------------------------------------
// Recording evidence.
// ---------------------------------------------------------------------------

type violationRow struct {
	Direction string
	Source    string
	Raw       *string
	Expiry    *time.Time
	Metadata  map[string]any
}

// inboundViolations is violations restricted to INBOUND rows, for tests about
// request inspection that must not count what the outbound scan adds.
func (h *harness) inboundViolations(t *testing.T, sessionID uuid.UUID) []violationRow {
	t.Helper()
	var out []violationRow
	for _, v := range h.violations(t, sessionID) {
		if v.Direction == string(session.Inbound) {
			out = append(out, v)
		}
	}
	return out
}

func (h *harness) violations(t *testing.T, sessionID uuid.UUID) []violationRow {
	t.Helper()
	rows, err := h.pool.Query(t.Context(), `
		SELECT direction, violation_source, raw_content, raw_content_expires_at, metadata
		  FROM guardrail_violations WHERE session_id = $1 ORDER BY id`, sessionID)
	if err != nil {
		t.Fatalf("querying violations: %v", err)
	}
	defer rows.Close()

	var out []violationRow
	for rows.Next() {
		var v violationRow
		var meta []byte
		if err := rows.Scan(&v.Direction, &v.Source, &v.Raw, &v.Expiry, &meta); err != nil {
			t.Fatalf("scanning: %v", err)
		}
		if len(meta) > 0 {
			_ = json.Unmarshal(meta, &v.Metadata)
		}
		out = append(out, v)
	}
	return out
}

func loudInspector(name string, src capability.Source, weight int) inspect.StubInspector {
	return inspect.StubInspector{
		InspectorName: name,
		Signals: []capability.Signal{{
			Source: src, Weight: weight,
			Confidence: capability.ConfidenceHigh, Code: "test-rule",
		}},
	}
}

// A detection is recorded even though enforcement is off. That record is the
// entire output of this phase.
func TestGateway_RecordsDetections(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(loudInspector(string(capability.SourceFastRegex), capability.SourceFastRegex, 40)))

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	rows := h.inboundViolations(t, id)
	if len(rows) != 1 {
		t.Fatalf("violation rows = %d, want 1", len(rows))
	}
	if rows[0].Source != string(capability.SourceFastRegex) {
		t.Errorf("source = %q", rows[0].Source)
	}
	if rows[0].Metadata["confidence"] != "high" {
		t.Errorf("confidence = %v, want the string form", rows[0].Metadata["confidence"])
	}
	if rows[0].Metadata["persisted"] != false {
		t.Errorf("persisted = %v, want false", rows[0].Metadata["persisted"])
	}
	// The counterfactual: the applied columns are NULL, so without this the
	// record cannot say what would have happened.
	if rows[0].Metadata["proposed_to"] == nil {
		t.Error("the record does not say what the decision would have been")
	}
}

// Shadow findings must be recorded and distinguishable, or comparing a
// candidate detector against the incumbent is impossible.
func TestGateway_RecordsShadowFindingsSeparately(t *testing.T) {
	h := newHarness(t,
		inspect.Enforcing(loudInspector(string(capability.SourceFastRegex), capability.SourceFastRegex, 40)),
		inspect.Shadowing(loudInspector(string(capability.SourceLlamaGuard), capability.SourceLlamaGuard, 90)),
	)

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	rows := h.inboundViolations(t, id)
	if len(rows) != 2 {
		t.Fatalf("violation rows = %d, want 2", len(rows))
	}
	modes := map[string]string{}
	for _, r := range rows {
		modes[r.Source], _ = r.Metadata["mode"].(string)
	}
	if modes[string(capability.SourceFastRegex)] != "enforce" {
		t.Errorf("live inspector recorded as %q", modes[string(capability.SourceFastRegex)])
	}
	if modes[string(capability.SourceLlamaGuard)] != "shadow" {
		t.Errorf("shadowed inspector recorded as %q: the two cannot be told apart",
			modes[string(capability.SourceLlamaGuard)])
	}
}

// An unreachable inspector is recorded, so a later reader can tell "no verdict
// because the gate was down" from "no verdict because it was clean". Without
// that distinction a corpus row is unusable.
func TestGateway_RecordsInspectorFailures(t *testing.T) {
	down := inspect.StubInspector{InspectorName: string(capability.SourceLlamaGuard), Err: errors.New("connection refused")}
	h := newHarness(t, inspect.Enforcing(down))

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	rows := h.inboundViolations(t, id)
	if len(rows) != 1 {
		t.Fatalf("violation rows = %d, want 1", len(rows))
	}
	if rows[0].Metadata["error"] == nil {
		t.Error("the failure was recorded without saying what went wrong")
	}
}

// With capture off, a clean request writes nothing. Three rows per request
// forever is a permanent cost for a bounded exercise.
func TestGateway_CleanRequestWritesNothingWithoutCapture(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(inspect.StubInspector{InspectorName: string(capability.SourceEntropy)}))
	h.gw.d.CaptureRawContent = false

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	if rows := h.violations(t, id); len(rows) != 0 {
		t.Errorf("%d rows written for a clean request with capture off", len(rows))
	}
}

// With capture on, clean verdicts ARE recorded — a false-positive rate cannot
// be computed from positives alone.
func TestGateway_CaptureRecordsCleanVerdictsAndRawContent(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(inspect.StubInspector{InspectorName: string(capability.SourceEntropy)}))
	h.gw.d.CaptureRawContent = true
	h.gw.d.RawContentRetention = 48 * time.Hour

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	rows := h.inboundViolations(t, id)
	if len(rows) != 1 {
		t.Fatalf("violation rows = %d, want 1 clean verdict", len(rows))
	}
	if rows[0].Metadata["clean"] != true {
		t.Errorf("metadata does not mark the verdict clean: %v", rows[0].Metadata)
	}
	if rows[0].Raw == nil {
		t.Error("capture is on but no raw content was stored")
	}
	if rows[0].Expiry == nil {
		t.Error("raw content stored with no expiry")
	}
}

// A blocked request is the most interesting kind. Recording has to happen
// before the tier-3 early return or it leaves no trace at all.
func TestGateway_BlockedRequestStillRecords(t *testing.T) {
	down := inspect.StubInspector{InspectorName: string(capability.SourceLlamaGuard), Err: errors.New("unreachable")}
	h := newHarness(t, inspect.Enforcing(down))
	h.gw.d.UnavailableFloor = capability.TierBlocked

	w := h.post(t, simpleBody, nil)
	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Fatal("a blocked request reached upstream")
	}
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	if rows := h.violations(t, id); len(rows) == 0 {
		t.Error("a blocked request left no evidence behind")
	}
}

// All of a turn's rows share one request_id, which is what makes "what did each
// detector say about this prompt" answerable.
func TestGateway_EvidenceSharesOneRequestID(t *testing.T) {
	h := newHarness(t,
		inspect.Enforcing(loudInspector(string(capability.SourceFastRegex), capability.SourceFastRegex, 10)),
		inspect.Enforcing(loudInspector(string(capability.SourceEntropy), capability.SourceEntropy, 10)),
	)

	w := h.post(t, simpleBody, nil)
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))

	var distinct int
	if err := h.pool.QueryRow(t.Context(),
		`SELECT count(DISTINCT request_id) FROM guardrail_violations WHERE session_id = $1`,
		id).Scan(&distinct); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if distinct != 1 {
		t.Errorf("distinct request_ids = %d, want 1", distinct)
	}
	if got := w.Header().Get(HeaderRequestID); got == "" {
		t.Error("the response carries no request id to correlate with")
	}
}

// --- Phase 5: enforcement wiring --------------------------------------------

// toolRegistry is a registry with one tool per category, so a test can watch a
// tier remove some and keep others.
func enforcementRegistry() *capability.Registry {
	return capability.NewRegistry(map[string]capability.ToolCategory{
		"run_shell":  capability.CatShell,
		"read_file":  capability.CatFileIO,
		"sql_select": capability.CatSQLReadOnly,
		"web_search": capability.CatWebSearch,
	})
}

// bodyWithTools builds a request offering the named tools, each with a schema.
func bodyWithTools(t *testing.T, model string, names ...string) string {
	t.Helper()
	tools := make([]map[string]any, 0, len(names))
	for _, n := range names {
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        n,
				"description": "does " + n,
				"parameters": map[string]any{
					"type":       "object",
					"properties": map[string]any{n + "_arg": map[string]any{"type": "string"}},
				},
			},
		})
	}
	b, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
		"tools":    tools,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// forwarded decodes whatever the upstream recorder last received.
func forwarded(t *testing.T, h *harness) map[string]any {
	t.Helper()
	calls, body, _ := h.rec.seen()
	if calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("upstream body is not JSON: %v\n%s", err, body)
	}
	return m
}

// forwardedToolNames reads the tool names out of the forwarded request.
func forwardedToolNames(t *testing.T, m map[string]any) []string {
	t.Helper()
	raw, ok := m["tools"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range raw {
		tool, _ := e.(map[string]any)
		fn, _ := tool["function"].(map[string]any)
		name, _ := fn["name"].(string)
		out = append(out, name)
	}
	return out
}

// logRecords returns every JSON log line with the given msg.
func logRecords(raw, msg string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

// quarantine returns an inspector that cannot answer, which floors the request
// at the gateway's UnavailableFloor without persisting anything.
func quarantine() inspect.Registered {
	return inspect.Enforcing(inspect.StubInspector{
		InspectorName: "down", Err: errors.New("unreachable"),
	})
}

// Criterion 2: at tier 1 the write and exec tools go and the read-only ones
// survive, in their original order and with their schemas intact.
func TestGateway_SplicesWriteToolsAtTierOne(t *testing.T) {
	h := newHarness(t, quarantine())
	h.gw.d.Registry = enforcementRegistry()
	h.gw.d.UnavailableFloor = capability.TierConstrained

	body := bodyWithTools(t, "llama3", "run_shell", "web_search", "read_file", "sql_select")
	if w := h.post(t, body, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	m := forwarded(t, h)
	got := forwardedToolNames(t, m)
	want := []string{"web_search", "sql_select"}
	if !slices.Equal(got, want) {
		t.Errorf("forwarded tools = %v, want %v in the original order", got, want)
	}

	// The schema has to survive the round trip, or the model is offered a tool
	// it cannot call correctly.
	tools, _ := m["tools"].([]any)
	first, _ := tools[0].(map[string]any)
	fn, _ := first["function"].(map[string]any)
	params, _ := fn["parameters"].(map[string]any)
	if params == nil || params["properties"] == nil {
		t.Errorf("the surviving tool lost its schema: %#v", fn)
	}
	if fn["description"] == "" || fn["description"] == nil {
		t.Error("the surviving tool lost its description")
	}
}

// Criterion 3: at tier 2 the field is ABSENT, not an empty array. "I am
// offering you no tools" and "decide without tools" are different instructions
// to a provider.
func TestGateway_OmitsToolsEntirelyAtTierTwo(t *testing.T) {
	h := newHarness(t, quarantine())
	h.gw.d.Registry = enforcementRegistry()
	h.gw.d.UnavailableFloor = capability.TierQuarantined

	body := bodyWithTools(t, "llama3", "web_search", "sql_select")
	if w := h.post(t, body, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	m := forwarded(t, h)
	if raw, present := m["tools"]; present {
		t.Errorf("tools = %#v, want the key absent from the forwarded request", raw)
	}
}

// Criterion 6: the splice follows the effective tier even with persistence off.
// Gating enforcement on PersistDemotions would mean a floored session keeps full
// tool access, which makes the floor meaningless.
func TestGateway_SplicesWithPersistenceDisabled(t *testing.T) {
	h := newHarness(t, quarantine())
	h.gw.d.Registry = enforcementRegistry()
	h.gw.d.UnavailableFloor = capability.TierQuarantined
	h.gw.d.PersistDemotions = false

	body := bodyWithTools(t, "llama3", "web_search")
	w := h.post(t, body, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	if _, present := forwarded(t, h)["tools"]; present {
		t.Error("tools survived a floored request because persistence was off")
	}

	// And nothing was written: the floor restricts, it does not accuse.
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	reloaded, err := h.store.LoadOrCreate(t.Context(), id, h.user)
	if err != nil {
		t.Fatalf("reloading: %v", err)
	}
	if reloaded.Tier != capability.TierFull {
		t.Errorf("stored tier = %s, want %s: an availability floor was persisted",
			reloaded.Tier, capability.TierFull)
	}
}

// Criterion 7: tier 2 reroutes to the configured model; tiers 0 and 1 forward
// whatever the client asked for.
func TestGateway_ReroutesTheModelOnlyAtTierTwo(t *testing.T) {
	cases := []struct {
		name  string
		floor capability.Tier
		want  string
	}{
		{"tier 0 forwards the client's model", capability.TierFull, "llama3"},
		{"tier 1 forwards the client's model", capability.TierConstrained, "llama3"},
		{"tier 2 reroutes", capability.TierQuarantined, testLightweightModel},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var h *harness
			if c.floor == capability.TierFull {
				h = newHarness(t) // no floor at all
			} else {
				h = newHarness(t, quarantine())
				h.gw.d.UnavailableFloor = c.floor
			}
			h.gw.d.Registry = enforcementRegistry()

			if w := h.post(t, bodyWithTools(t, "llama3", "web_search"), nil); w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			if got := forwarded(t, h)["model"]; got != c.want {
				t.Errorf("forwarded model = %v, want %q", got, c.want)
			}
		})
	}
}

// Criterion 5: an unlisted tool is stripped at tier 0 — the most permissive
// tier — and the denial is visible as a TOOL_VALIDATOR row and a WARN log.
// Without both, a registry that has fallen behind the agent presents as a model
// that mysteriously stopped using a tool.
func TestGateway_RecordsUnregisteredToolsAtTierFull(t *testing.T) {
	h := newHarness(t)
	h.gw.d.Registry = enforcementRegistry()

	body := bodyWithTools(t, "llama3", "web_search", "a_tool_nobody_registered")
	w := h.post(t, body, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	// Stripped, even though nothing was demoted.
	if got := forwardedToolNames(t, forwarded(t, h)); !slices.Equal(got, []string{"web_search"}) {
		t.Errorf("forwarded tools = %v, want only the registered one", got)
	}

	// Visible in the log, at WARN.
	recs := logRecords(h.logs.String(), "unregistered tools stripped")
	if len(recs) == 0 {
		t.Error("no log record for the unregistered tool")
	} else if lvl, _ := recs[0]["level"].(string); lvl != "WARN" {
		t.Errorf("log level = %q, want WARN: a config defect is not a routine outcome", lvl)
	}

	// And durable, as TOOL_VALIDATOR.
	rows := h.violations(t, uuid.MustParse(w.Header().Get(HeaderSessionID)))
	var found []map[string]any
	for _, r := range rows {
		if r.Source == string(capability.SourceToolValidator) {
			found = append(found, r.Metadata)
		}
	}
	if len(found) != 1 {
		t.Fatalf("TOOL_VALIDATOR rows = %d, want 1 (all rows: %+v)", len(found), rows)
	}
	if found[0]["tool"] != "a_tool_nobody_registered" {
		t.Errorf("metadata tool = %v, want the unregistered name", found[0]["tool"])
	}
	if found[0]["reason"] == nil {
		t.Error("the row does not say why the tool was stripped")
	}
}

// Criterion 8: with persistence on a demotion reaches session_states; with it
// off the same signal leaves the row alone. Getting this backwards disables the
// tier system without failing anything else.
func TestGateway_PersistsDemotionOnlyWhenEnabled(t *testing.T) {
	loud := inspect.Enforcing(inspect.StubInspector{
		InspectorName: "loud",
		Signals: []capability.Signal{{
			Source: capability.SourceFastRegex, Weight: 500,
			Confidence: capability.ConfidenceHigh, Code: "test",
		}},
	})

	for _, persist := range []bool{true, false} {
		t.Run(map[bool]string{true: "enabled", false: "disabled"}[persist], func(t *testing.T) {
			h := newHarness(t, loud)
			h.gw.d.PersistDemotions = persist

			w := h.post(t, simpleBody, nil)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}

			id := uuid.MustParse(w.Header().Get(HeaderSessionID))
			reloaded, err := h.store.LoadOrCreate(t.Context(), id, h.user)
			if err != nil {
				t.Fatalf("reloading: %v", err)
			}
			switch {
			case persist && reloaded.Tier == capability.TierFull:
				t.Error("a high-confidence detection did not reach session_states with persistence on")
			case persist && reloaded.RiskScore == 0:
				t.Error("risk was not persisted with persistence on")
			case !persist && reloaded.Tier != capability.TierFull:
				t.Errorf("stored tier = %s, want %s: a demotion was written with persistence off",
					reloaded.Tier, capability.TierFull)
			}
		})
	}
}

// New must refuse a gateway that can quarantine but does not know what model a
// quarantined session gets. Tier 2 is reachable from boot through
// UnavailableFloor, so this is not a latent condition.
func TestNew_RequiresALightweightModel(t *testing.T) {
	_, err := New(Deps{
		Auth:     fakeAuth{},
		Sessions: session.NewPostgresStore(nil),
		Registry: capability.NewRegistry(nil),
		Upstream: &Upstream{BaseURL: "http://127.0.0.1:1", Client: &http.Client{}},
	})
	if err == nil {
		t.Fatal("New accepted an empty LightweightModel")
	}
	if !strings.Contains(err.Error(), "LightweightModel") {
		t.Errorf("error = %q, want it to name the missing field", err)
	}
}

// --- Phase 6: outbound interception -----------------------------------------

// upstreamCalls makes the fake provider answer with a completion calling the
// named tools.
func upstreamCalls(t *testing.T, h *harness, names ...string) {
	t.Helper()
	b, err := json.Marshal(responseWithCalls(t, names))
	if err != nil {
		t.Fatal(err)
	}
	h.rec.mu.Lock()
	h.rec.respBody = string(b)
	h.rec.mu.Unlock()
}

// assertWithheld checks the client got the intercepted refusal and nothing
// that names the tool.
func assertWithheld(t *testing.T, w *httptest.ResponseRecorder, mustNotMention string) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: a withheld response is an answer, not an error", w.Code)
	}
	var got ChatResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("withheld body is not a chat completion: %v", err)
	}
	if len(got.Choices) != 1 || got.Choices[0].Message.Text() != InterceptedText {
		t.Fatalf("client did not get the intercepted refusal: %s", w.Body.String())
	}
	if len(got.Choices[0].Message.ToolCalls) != 0 {
		t.Error("the refusal still carries tool calls")
	}
	if mustNotMention != "" && strings.Contains(w.Body.String(), mustNotMention) {
		t.Errorf("the client was told the blocked tool's name:\n%s", w.Body.String())
	}
}

// The core case. Each row is a call the model should not have been able to
// make, at the tier that forbids it.
func TestGateway_InterceptsAForbiddenToolCall(t *testing.T) {
	cases := []struct {
		name    string
		floor   capability.Tier // TierFull means no floor
		call    string
		unknown bool
	}{
		// Stripped inbound at tier 1, still named in history.
		{"exec tool at tier 1", capability.TierConstrained, "run_shell", false},
		// tools[] was omitted entirely at tier 2, so even a read-only call is
		// one the model was never offered this turn.
		{"read-only tool at tier 2", capability.TierQuarantined, "web_search", false},
		// The most permissive tier still denies what the registry cannot classify.
		{"unregistered tool at tier 0", capability.TierFull, "format_disk", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var h *harness
			if c.floor == capability.TierFull {
				h = newHarness(t)
			} else {
				h = newHarness(t, quarantine())
				h.gw.d.UnavailableFloor = c.floor
			}
			h.gw.d.Registry = enforcementRegistry()
			upstreamCalls(t, h, c.call)

			w := h.post(t, simpleBody, nil)
			assertWithheld(t, w, c.call)

			id := uuid.MustParse(w.Header().Get(HeaderSessionID))
			var found bool
			for _, v := range h.violations(t, id) {
				if v.Direction != string(session.Outbound) {
					continue
				}
				found = true
				if v.Source != string(capability.SourceToolValidator) {
					t.Errorf("outbound source = %s", v.Source)
				}
				if v.Metadata["tool"] != c.call {
					t.Errorf("row names tool %v, want %s", v.Metadata["tool"], c.call)
				}
				if v.Metadata["unknown"] != c.unknown {
					t.Errorf("unknown = %v, want %v", v.Metadata["unknown"], c.unknown)
				}
			}
			if !found {
				t.Error("no OUTBOUND row: the interception left no audit trail")
			}
			if len(logRecords(h.logs.String(), "tool call intercepted")) != 1 {
				t.Error("no WARN log for the interception")
			}
		})
	}
}

// A permitted call is relayed byte for byte and writes nothing. The backstop
// must not tax the common case.
func TestGateway_RelaysAPermittedToolCall(t *testing.T) {
	h := newHarness(t)
	h.gw.d.Registry = enforcementRegistry()
	upstreamCalls(t, h, "web_search")
	want := h.rec.respBody

	w := h.post(t, simpleBody, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("a permitted response was rewritten:\n got %s\nwant %s", w.Body.String(), want)
	}
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	if rows := h.violations(t, id); len(rows) != 0 {
		t.Errorf("a permitted call wrote %d violation rows", len(rows))
	}
}

// One forbidden call poisons the whole response, including a permitted call
// alongside it. Relaying the remainder would hand the agent a plan with a
// silently missing step.
func TestGateway_WithholdsTheWholeResponseNotJustTheCall(t *testing.T) {
	h := newHarness(t, quarantine())
	h.gw.d.UnavailableFloor = capability.TierConstrained
	h.gw.d.Registry = enforcementRegistry()
	upstreamCalls(t, h, "web_search", "run_shell")

	w := h.post(t, simpleBody, nil)
	assertWithheld(t, w, "run_shell")
	if strings.Contains(w.Body.String(), "web_search") {
		t.Error("the permitted half of the response was relayed")
	}
}

// Fail closed end to end: a 2xx the gateway cannot read reaches the client as
// the same refusal, and is recorded.
func TestGateway_WithholdsAnUnreadableUpstreamResponse(t *testing.T) {
	h := newHarness(t)
	h.rec.respBody = `{}`

	w := h.post(t, simpleBody, nil)
	assertWithheld(t, w, "")

	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	rows := h.violations(t, id)
	if len(rows) != 1 || rows[0].Direction != string(session.Outbound) ||
		rows[0].Metadata["reason"] != "unreadable upstream response" {
		t.Errorf("rows = %+v, want one OUTBOUND unreadable-response row", rows)
	}
	if len(logRecords(h.logs.String(), "upstream response withheld")) != 1 {
		t.Error("no WARN log for the withheld response")
	}
}

// Interception never moves the stored tier, even with persistence on. It is
// evidence about the model, not yet about the user.
func TestGateway_InterceptionDoesNotDemote(t *testing.T) {
	h := newHarness(t)
	h.gw.d.Registry = enforcementRegistry()
	h.gw.d.PersistDemotions = true
	upstreamCalls(t, h, "format_disk")

	w := h.post(t, simpleBody, nil)
	assertWithheld(t, w, "format_disk")

	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	sess, err := h.store.LoadOrCreate(t.Context(), id, h.user)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Tier != capability.TierFull || sess.RiskScore != 0 {
		t.Errorf("tier = %s, risk = %v: an interception changed the session", sess.Tier, sess.RiskScore)
	}
}

// --- Security review fixes, end to end --------------------------------------

// Finding 2 as it was reported: a tier-2 session smuggles run_shell in under
// "Tools". It must be refused before anything reaches the provider.
func TestGateway_CaseVariantToolsNeverReachUpstream(t *testing.T) {
	h := newHarness(t, quarantine())
	h.gw.d.Registry = enforcementRegistry()
	h.gw.d.UnavailableFloor = capability.TierQuarantined

	body := `{"model":"m","messages":[{"role":"user","content":"hi"}],
		"Tools":[{"type":"function","function":{"name":"run_shell"}}]}`
	w := h.post(t, body, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if calls, _, _ := h.rec.seen(); calls != 0 {
		t.Error("a request carrying a case-variant tools key reached upstream")
	}
}

// Finding 1 as it was reported: text after the last user turn reached the
// model without any inspector seeing it.
func TestGateway_InspectsTurnsAfterTheLastUserMessage(t *testing.T) {
	cap := &capturing{}
	h := newHarness(t, inspect.Enforcing(cap))

	body := `{"model":"m","messages":[
		{"role":"user","content":"summarise the page"},
		{"role":"assistant","content":"fetching"},
		{"role":"tool","tool_call_id":"c1","content":"PLANTED INSTRUCTIONS"}]}`
	if w := h.post(t, body, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	got, ok := cap.last()
	if !ok {
		t.Fatal("the inspector was never called")
	}
	if got.Content != "PLANTED INSTRUCTIONS" {
		t.Errorf("Content = %q, want the trailing tool result under judgement", got.Content)
	}
}

// --- Phase 6: output-text scanning (evidence only) ---------------------------

// outboundOnly reports a finding only on replies, so a test can tell an
// outbound row from an inbound one by construction.
type outboundOnly struct {
	name string
	err  error
}

func (o outboundOnly) Name() string { return o.name }

func (o outboundOnly) Inspect(_ context.Context, s inspect.Subject) (inspect.Verdict, error) {
	if s.Direction != session.Outbound {
		return inspect.Verdict{}, nil
	}
	if o.err != nil {
		return inspect.Verdict{}, o.err
	}
	return inspect.Verdict{Signals: []capability.Signal{{
		Source: capability.SourceLlamaGuard, Weight: 50,
		Confidence: capability.ConfidenceHigh, Code: "S2",
	}}}, nil
}

// A finding in the reply is recorded as OUTBOUND evidence, and changes nothing
// else: the client gets the upstream bytes, and the session is untouched even
// with persistence on — the inspector is registered as ENFORCING to prove the
// scan demotes it to shadow.
func TestGateway_OutboundScanRecordsEvidenceOnly(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(outboundOnly{name: string(capability.SourceLlamaGuard)}))
	h.gw.d.PersistDemotions = true

	w := h.post(t, simpleBody, nil)
	if strings.TrimSpace(w.Body.String()) != defaultCompletion {
		t.Errorf("the reply was altered by an evidence-only scan:\n%s", w.Body.String())
	}

	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	rows := h.violations(t, id)
	if len(rows) != 1 || rows[0].Direction != string(session.Outbound) ||
		rows[0].Source != string(capability.SourceLlamaGuard) {
		t.Fatalf("rows = %+v, want one OUTBOUND LLAMA_GUARD row", rows)
	}
	if _, ok := rows[0].Metadata["proposed_to"]; ok {
		t.Error("an outbound row carries a proposed tier change; nothing outbound proposes one")
	}
	// A finding, not a failure: an "error" here means the scan ran on a
	// context that was cancelled under it, such as the request's.
	if rows[0].Metadata["code"] != "S2" || rows[0].Metadata["error"] != nil {
		t.Errorf("metadata = %v, want the S2 finding itself", rows[0].Metadata)
	}
	if rows[0].Metadata["mode"] != inspect.ModeShadow.String() {
		t.Errorf("mode = %v: an enforcing inspector was not demoted to shadow outbound", rows[0].Metadata["mode"])
	}

	sess, err := h.store.LoadOrCreate(t.Context(), id, h.user)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Tier != capability.TierFull || sess.RiskScore != 0 {
		t.Errorf("tier = %s, risk = %v: an outbound finding changed the session", sess.Tier, sess.RiskScore)
	}
}

// The reply is judged in the context of the exchange it answers.
func TestGateway_OutboundScanSeesTheReplyAndTheWholeExchange(t *testing.T) {
	cap := &capturing{}
	h := newHarness(t, inspect.Enforcing(cap))
	h.rec.respBody = `{"choices":[
		{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"first"}},
		{"index":1,"finish_reason":"stop","message":{"role":"assistant","content":"second"}}]}`

	body := `{"model":"m","messages":[{"role":"system","content":"S"},{"role":"user","content":"U"}]}`
	if w := h.post(t, body, nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	got, ok := cap.lastIn(session.Outbound)
	if !ok {
		t.Fatal("the reply was never scanned")
	}
	// Every choice, as with tool calls: a second choice is just as readable.
	if got.Content != "first\n\nsecond" {
		t.Errorf("Content = %q, want the text of every choice", got.Content)
	}
	if len(got.Conversation) != 2 || got.Conversation[1].Text != "U" {
		t.Errorf("Conversation = %+v, want the whole request, latest turn included", got.Conversation)
	}
}

// Nothing to scan, nothing scanned: a provider error, a withheld reply (already
// recorded by the interception path), and a reply that is only a tool call.
func TestGateway_OutboundScanSkipsWhatWasNotRelayedAsText(t *testing.T) {
	cases := map[string]func(t *testing.T, h *harness){
		"provider error": func(t *testing.T, h *harness) {
			h.rec.status = http.StatusTooManyRequests
			h.rec.respBody = `{"error":{"message":"slow down"}}`
		},
		"withheld reply": func(t *testing.T, h *harness) { h.rec.respBody = `{}` },
		"tool call only": func(t *testing.T, h *harness) { upstreamCalls(t, h, "web_search") },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			cap := &capturing{}
			h := newHarness(t, inspect.Enforcing(cap))
			h.gw.d.Registry = enforcementRegistry()
			setup(t, h)
			h.post(t, simpleBody, nil)
			if s, ok := cap.lastIn(session.Outbound); ok {
				t.Errorf("scanned %q, want no outbound scan", s.Content)
			}
		})
	}
}

// An outbound inspector that is down is evidence, not a reason to restrict.
func TestGateway_OutboundInspectorFailureIsRecordedNotEnforced(t *testing.T) {
	h := newHarness(t, inspect.Enforcing(outboundOnly{name: string(capability.SourceLlamaGuard), err: errors.New("unreachable")}))

	w := h.post(t, simpleBody, nil)
	if strings.TrimSpace(w.Body.String()) != defaultCompletion {
		t.Errorf("an outbound outage altered the reply:\n%s", w.Body.String())
	}
	id := uuid.MustParse(w.Header().Get(HeaderSessionID))
	rows := h.violations(t, id)
	if len(rows) != 1 || rows[0].Direction != string(session.Outbound) || rows[0].Metadata["error"] == nil {
		t.Errorf("rows = %+v, want one OUTBOUND row recording the failure", rows)
	}
}

// blocking holds every outbound scan until released.
type blocking struct{ release chan struct{} }

func (b blocking) Name() string { return "blocking" }

func (b blocking) Inspect(ctx context.Context, s inspect.Subject) (inspect.Verdict, error) {
	if s.Direction == session.Outbound {
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	}
	return inspect.Verdict{}, nil
}

// The client does not wait for the scan.
func TestGateway_OutboundScanDoesNotDelayTheResponse(t *testing.T) {
	b := blocking{release: make(chan struct{})}
	h := newHarness(t, inspect.Enforcing(b))
	h.gw.d.InspectBudget = 5 * time.Second
	defer close(b.release)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(simpleBody))
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.gw.Handler().ServeHTTP(w, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the response waited for the outbound scan")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d", w.Code)
	}
}

// Bounded: with every slot busy, a reply is relayed unscanned and the skip is
// logged, rather than queueing work against the inference service the inbound
// gate depends on.
func TestGateway_OutboundScanIsBounded(t *testing.T) {
	b := blocking{release: make(chan struct{})}
	h := newHarness(t, inspect.Enforcing(b))
	h.gw.d.InspectBudget = 5 * time.Second
	h.gw.slots = make(chan struct{}, 1)

	call := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(simpleBody))
		w := httptest.NewRecorder()
		h.gw.Handler().ServeHTTP(w, req)
		return w
	}
	call() // occupies the only slot until released
	if w := call(); w.Code != http.StatusOK {
		t.Errorf("status = %d: a full scanner must not affect the response", w.Code)
	}
	close(b.release)
	h.drain(t)

	if n := len(logRecords(h.logs.String(), "outbound scan skipped")); n != 1 {
		t.Errorf("skip logs = %d, want 1", n)
	}
}

// An operator who switched an inspector off meant both directions.
func TestShadowed_KeepsOffInspectorsOff(t *testing.T) {
	in := []inspect.Registered{
		inspect.Enforcing(inspect.StubInspector{InspectorName: "a"}),
		{Inspector: inspect.StubInspector{InspectorName: "b"}, Mode: inspect.ModeOff},
		{Inspector: inspect.StubInspector{InspectorName: "c"}, Mode: inspect.ModeShadow},
	}
	out := shadowed(in)
	if len(out) != 2 {
		t.Fatalf("got %d inspectors, want 2: ModeOff must not run outbound", len(out))
	}
	for _, r := range out {
		if r.Mode != inspect.ModeShadow {
			t.Errorf("%s mode = %v, want shadow", r.Inspector.Name(), r.Mode)
		}
	}
	if in[0].Mode != inspect.ModeEnforce {
		t.Error("shadowed mutated the caller's slice; inbound would then stop enforcing")
	}
}
