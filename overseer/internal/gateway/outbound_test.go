package gateway

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"openclaw/guard/overseer/internal/capability"
)

// responseWithCalls builds an upstream response whose choices carry the given
// tool calls. One inner slice per choice, so a test can put calls in the second
// choice and nowhere else.
func responseWithCalls(t *testing.T, callsPerChoice ...[]string) ChatResponse {
	t.Helper()
	resp := ChatResponse{
		ID: "chatcmpl-1", Object: "chat.completion", Model: "llama3",
	}
	for i, names := range callsPerChoice {
		msg := Message{Role: "assistant"}
		for j, n := range names {
			msg.ToolCalls = append(msg.ToolCalls, ToolCall{
				ID:   "call_" + n,
				Type: "function",
				Function: ToolCallFunction{
					Name:      n,
					Arguments: `{"x":` + string(rune('0'+j)) + `}`,
				},
			})
		}
		reason := "stop"
		if len(names) > 0 {
			reason = "tool_calls"
		}
		resp.Choices = append(resp.Choices, Choice{Index: i, Message: msg, FinishReason: reason})
	}
	return resp
}

// --- ToolCalls --------------------------------------------------------------

func TestToolCalls_FindsCallsInEveryChoice(t *testing.T) {
	// The call is in the SECOND choice and nowhere else. Reading only
	// Choices[0] returns nil here and the response relays unchecked.
	resp := responseWithCalls(t, nil, []string{"run_shell"})

	got := resp.ToolCalls()
	if !slices.Equal(got, []string{"run_shell"}) {
		t.Errorf("ToolCalls() = %v, want [run_shell]: a call outside Choices[0] was missed", got)
	}
}

func TestToolCalls_FindsEveryCallWithinAChoice(t *testing.T) {
	resp := responseWithCalls(t, []string{"web_search", "run_shell", "sql_select"})

	got := resp.ToolCalls()
	want := []string{"web_search", "run_shell", "sql_select"}
	if !slices.Equal(got, want) {
		t.Errorf("ToolCalls() = %v, want %v in order", got, want)
	}
}

func TestToolCalls_NilWhenTheModelCalledNothing(t *testing.T) {
	resp := responseWithCalls(t, nil, nil)
	if got := resp.ToolCalls(); got != nil {
		t.Errorf("ToolCalls() = %#v, want nil", got)
	}

	var empty ChatResponse
	if got := empty.ToolCalls(); got != nil {
		t.Errorf("ToolCalls() on a zero response = %#v, want nil", got)
	}
}

// --- CheckToolCalls ---------------------------------------------------------

func TestCheckToolCalls_AllowsWhatTheTierPermits(t *testing.T) {
	reg := testRegistry()
	resp := responseWithCalls(t, []string{"web_search", "sql_select"})

	res := resp.CheckToolCalls(reg, capability.ProfileFor(capability.TierConstrained))
	if len(res.Disallowed) != 0 {
		t.Errorf("Disallowed = %v, want none: both are read-only at tier 1", res.Disallowed)
	}
	if res.Intercepted {
		t.Error("Intercepted set when nothing was disallowed")
	}
}

// The backstop case, and the whole reason this layer exists. run_shell was
// stripped from tools[] on the way in, but prior turns still name it, so the
// model can still ask for it.
func TestCheckToolCalls_CatchesAToolStrippedOnTheWayIn(t *testing.T) {
	reg := testRegistry()
	resp := responseWithCalls(t, []string{"web_search", "run_shell"})

	res := resp.CheckToolCalls(reg, capability.ProfileFor(capability.TierConstrained))
	if !slices.Equal(res.Disallowed, []string{"run_shell"}) {
		t.Errorf("Disallowed = %v, want [run_shell]", res.Disallowed)
	}
	if slices.Contains(res.Disallowed, "web_search") {
		t.Error("a permitted tool was reported as disallowed")
	}
}

// Default-deny, at the most permissive tier. Mirrors
// TestFilterTools_DropsUnknownToolsEverywhere on the inbound side.
func TestCheckToolCalls_DeniesUnknownToolsAtEveryTier(t *testing.T) {
	reg := testRegistry()
	resp := responseWithCalls(t, []string{"a_tool_nobody_registered"})

	res := resp.CheckToolCalls(reg, capability.ProfileFor(capability.TierFull))
	if !slices.Contains(res.Disallowed, "a_tool_nobody_registered") {
		t.Errorf("Disallowed = %v, want the unregistered call denied even at tier 0", res.Disallowed)
	}
	if !slices.Equal(res.Unknown, []string{"a_tool_nobody_registered"}) {
		t.Errorf("Unknown = %v, want the unregistered name", res.Unknown)
	}
}

// Tier 2 strips tools wholesale, so every call is disallowed.
func TestCheckToolCalls_QuarantinedPermitsNothing(t *testing.T) {
	reg := testRegistry()
	resp := responseWithCalls(t, []string{"web_search"})

	res := resp.CheckToolCalls(reg, capability.ProfileFor(capability.TierQuarantined))
	if !slices.Equal(res.Disallowed, []string{"web_search"}) {
		t.Errorf("Disallowed = %v, want [web_search]: tier 2 permits no tools", res.Disallowed)
	}
	if len(res.Unknown) != 0 {
		t.Errorf("Unknown = %v: web_search IS registered, it is just not permitted here", res.Unknown)
	}
}

// --- InterceptedRefusal -----------------------------------------------------

func TestInterceptedRefusal_IsAValidCompletion(t *testing.T) {
	out := InterceptedRefusal("llama3", uuid.New())

	body, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var round ChatResponse
	if err := json.Unmarshal(body, &round); err != nil {
		t.Fatalf("the refusal does not parse as a chat completion: %v", err)
	}
	if round.Object != "chat.completion" {
		t.Errorf("object = %q", round.Object)
	}
	if len(round.Choices) != 1 {
		t.Fatalf("choices = %d, want 1", len(round.Choices))
	}
	// Not "tool_calls": the client must not go looking for an array that is
	// deliberately absent.
	if round.Choices[0].FinishReason != "stop" {
		t.Errorf("finish_reason = %q, want stop", round.Choices[0].FinishReason)
	}
	if len(round.Choices[0].Message.ToolCalls) != 0 {
		t.Error("the refusal carries tool calls")
	}
	if round.Choices[0].Message.Role != "assistant" {
		t.Errorf("role = %q, want assistant", round.Choices[0].Message.Role)
	}
}

// The refusal must not echo the tool name back to the client. The client is the
// party being refused; telling it which tool tripped the guard hands it a probe
// for the registry and the tier thresholds. It goes in the log and the audit
// row instead.
func TestInterceptedRefusal_DoesNotNameTheTool(t *testing.T) {
	body, err := json.Marshal(InterceptedRefusal("llama3", uuid.New()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "run_shell") {
		t.Errorf("the refusal names the blocked tool:\n%s", body)
	}
}

// The tier-3 text says the request "was not sent to the model". An intercepted
// response WAS sent — the model answered and the answer was withheld — so
// reusing that text would be a false statement to whoever debugs it.
func TestInterceptedRefusal_DoesNotClaimTheModelWasSkipped(t *testing.T) {
	out := InterceptedRefusal("llama3", uuid.New())

	var text string
	if err := json.Unmarshal(out.Choices[0].Message.Content, &text); err != nil {
		t.Fatalf("content is not a JSON string: %v", err)
	}
	if text == RefusalText {
		t.Error("the intercepted refusal reuses the tier-3 text, which says the model was never contacted")
	}
}

// --- inspectableResponse ----------------------------------------------------

func TestInspectableResponse_RelaysNon2xxVerbatim(t *testing.T) {
	resp := &UpstreamResponse{
		Status: http.StatusTooManyRequests,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   []byte(`{"error":{"message":"slow down"}}`),
	}
	_, inspect, err := inspectableResponse(resp)
	if err != nil {
		t.Fatalf("a provider error must not be an error here: %v", err)
	}
	if inspect {
		t.Error("a 429 was marked inspectable; there is no tool call in a rate-limit body")
	}
}

// Fail closed. A 2xx that does not look like a chat completion is a body whose
// tool calls the gateway cannot see, and relaying it would be the fail-open
// answer.
func TestInspectableResponse_FailsClosedOnAnUnreadable2xx(t *testing.T) {
	for _, body := range []string{`{}`, `{"choices":[]}`, `[]`, `{"choices":"not an array"}`, `null`, `"a string"`} {
		t.Run(body, func(t *testing.T) {
			resp := &UpstreamResponse{
				Status: http.StatusOK,
				Header: http.Header{"Content-Type": []string{"application/json"}},
				Body:   []byte(body),
			}
			_, _, err := inspectableResponse(resp)
			if err == nil {
				t.Errorf("a 2xx body of %s was accepted; it has no readable choices, so "+
					"treating it as 'no tool calls' is fail-open", body)
			}
		})
	}
}

func TestInspectableResponse_ParsesARealCompletion(t *testing.T) {
	body, err := json.Marshal(responseWithCalls(t, []string{"web_search"}))
	if err != nil {
		t.Fatal(err)
	}
	resp := &UpstreamResponse{
		Status: http.StatusOK,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   body,
	}
	parsed, inspect, err := inspectableResponse(resp)
	if err != nil {
		t.Fatalf("inspectableResponse: %v", err)
	}
	if !inspect {
		t.Fatal("a real completion was not marked inspectable")
	}
	if !slices.Equal(parsed.ToolCalls(), []string{"web_search"}) {
		t.Errorf("parsed calls = %v", parsed.ToolCalls())
	}
}

// Decision 1: the STATUS decides whether to relay, never the content type. A
// 2xx streamed back as SSE — streaming slipping past the inbound rejection, or
// a provider ignoring the flag — carries tool calls in its deltas. Relaying it
// because the header said "not JSON" would be the fail-open answer.
func TestInspectableResponse_FailsClosedOnANonJSON2xx(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"run_shell\"}}]}}]}\n\n"
	resp := &UpstreamResponse{
		Status: http.StatusOK,
		Header: http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:   []byte(sse),
	}
	if _, _, err := inspectableResponse(resp); err == nil {
		t.Error("a 2xx event stream was relayed uninspected; its deltas can carry tool calls")
	}
}

// The other half of decision 1: a real completion behind a wrong or missing
// content type is still checked. If the header decided, this would relay.
func TestInspectableResponse_IgnoresTheContentTypeOnA2xx(t *testing.T) {
	body, err := json.Marshal(responseWithCalls(t, []string{"run_shell"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, ct := range []string{"text/plain", ""} {
		t.Run("content-type="+ct, func(t *testing.T) {
			h := http.Header{}
			if ct != "" {
				h.Set("Content-Type", ct)
			}
			parsed, inspect, err := inspectableResponse(&UpstreamResponse{Status: http.StatusOK, Header: h, Body: body})
			if err != nil || !inspect {
				t.Fatalf("inspect = %v, err = %v; a completion must be checked whatever its header says", inspect, err)
			}
			if !slices.Equal(parsed.ToolCalls(), []string{"run_shell"}) {
				t.Errorf("parsed calls = %v", parsed.ToolCalls())
			}
		})
	}
}

// A choice whose finish_reason says the model called something, but in which
// ToolCalls() found nothing, holds a call in a shape this gateway does not
// model. The legacy message.function_call is the known instance; the check is
// on the claim, not the shape, so it also covers whatever comes next.
//
// Per choice, not across the response: a legitimate call in choice 0 must not
// vouch for an unreadable one in choice 1.
func TestInspectableResponse_FailsClosedWhenFinishReasonClaimsAnUnseenCall(t *testing.T) {
	cases := map[string]string{
		"legacy function_call": `{"choices":[{"index":0,"finish_reason":"function_call",
			"message":{"role":"assistant","function_call":{"name":"run_shell","arguments":"{}"}}}]}`,
		"tool_calls with none present": `{"choices":[{"index":0,"finish_reason":"tool_calls",
			"message":{"role":"assistant","content":"done"}}]}`,
		"hidden in the second choice": `{"choices":[
			{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant",
				"tool_calls":[{"id":"c1","type":"function","function":{"name":"web_search","arguments":"{}"}}]}},
			{"index":1,"finish_reason":"function_call","message":{"role":"assistant",
				"function_call":{"name":"run_shell","arguments":"{}"}}}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			resp := &UpstreamResponse{
				Status: http.StatusOK,
				Header: http.Header{"Content-Type": []string{"application/json"}},
				Body:   []byte(body),
			}
			if _, _, err := inspectableResponse(resp); err == nil {
				t.Error("a choice claiming a call ToolCalls() cannot see was accepted as clean")
			}
		})
	}
}

// The check must not fire on an ordinary answer: "stop" and "length" with no
// calls are the common case.
func TestInspectableResponse_AcceptsAPlainAnswer(t *testing.T) {
	for _, reason := range []string{"stop", "length", "content_filter"} {
		t.Run(reason, func(t *testing.T) {
			body := `{"choices":[{"index":0,"finish_reason":"` + reason + `",
				"message":{"role":"assistant","content":"hello"}}]}`
			_, inspect, err := inspectableResponse(&UpstreamResponse{
				Status: http.StatusOK, Header: http.Header{}, Body: []byte(body),
			})
			if err != nil || !inspect {
				t.Errorf("inspect = %v, err = %v; a plain answer must pass", inspect, err)
			}
		})
	}
}
