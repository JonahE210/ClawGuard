package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"openclaw/guard/overseer/internal/capability"
)

// Outbound checking is the backstop for inbound splicing, and it is not
// redundant with it.
//
// Inbound, the gateway removes tools the session may not use from tools[]. But
// the conversation the client sends still NAMES those tools: a prior assistant
// turn with tool_calls, a prior tool result, or simply a system prompt that
// lists them. A model reading that history can emit a call for a tool it was
// never offered this turn, either because it is pattern-matching on the
// transcript or because someone has arranged for it to. Nothing on the inbound
// path can prevent that, which is why the allowlist has to be enforced again on
// the way out, immediately before the client would act on it.
//
// The division of labour between the two directions:
//
//	inbound   removes capability from the request       (prevention)
//	outbound  refuses to relay a call that slipped past (interception)
//
// Both consult capability.Registry.Permitted, deliberately. Two independent
// implementations of "may this session call this tool" would drift, and the
// direction that drifted permissive would be the one nobody noticed.

// OutboundResult records what the outbound check found, for logging and for the
// audit trail.
type OutboundResult struct {
	// Calls is every tool call the model emitted, across every choice, in the
	// order encountered.
	Calls []string

	// Disallowed are the calls the effective profile does not permit. Non-empty
	// means the response was intercepted.
	Disallowed []string

	// Unknown are calls naming a tool absent from the registry entirely.
	//
	// A subset of Disallowed, not an alternative to it — same union convention
	// as SpliceResult. Separate because the two mean different things: a known
	// tool called at the wrong tier is the backstop working, while an unknown
	// one is a registry that has fallen behind the agent.
	Unknown []string

	// Intercepted is true when the upstream response was replaced rather than
	// relayed.
	Intercepted bool
}

// ToolCalls returns every tool call name in the response.
//
// TODO(jonah): yours.
//
// EVERY choice, not just Choices[0], and every call within each choice. A
// response may carry n > 1 choices, and each message may carry several calls.
//
// This is the exact shape of the phase-5 inspection bug the security review
// found: inbound inspection anchored its window on one message index and
// everything outside that window went unexamined. The equivalent mistake here
// is reading Choices[0].Message.ToolCalls and calling it done — a provider
// asked for n=2 would then have its second choice unchecked, and that choice is
// just as actionable by the client.
//
// Order preserved, nil when the model called nothing.
//
// outbound_test.go is the specification.
func (r ChatResponse) ToolCalls() []string {
	var res []string
	for _, choice := range r.Choices {
		for _, call := range choice.Message.ToolCalls {
			res = append(res, call.Function.Name)
		}
	}
	return res
}

// CheckToolCalls reports which of the model's tool calls the profile forbids.
//
// TODO(jonah): yours.
//
// capability.Registry.Permitted is the single decision point — the same one the
// inbound splice uses through Registry.FilterTools. Do not re-derive the
// decision from Profile.Allows and CategoryOf here; that is how the two
// directions drift apart.
//
// Registry.CategoryOf's second return value distinguishes Unknown from merely
// Disallowed, exactly as in ChatRequest.UnknownTools.
//
// Note what this does NOT do: it makes no judgement about the arguments. A
// permitted tool called with hostile arguments is a phase-7 problem and needs a
// classifier, not an allowlist.
func (r ChatResponse) CheckToolCalls(reg *capability.Registry, p capability.Profile) OutboundResult {
	var result OutboundResult
	for _, call := range r.ToolCalls() {
		if !reg.Permitted(p, call) {
			result.Disallowed = append(result.Disallowed, call)
		}
		if _, ok := reg.CategoryOf(call); !ok {
			result.Unknown = append(result.Unknown, call)
		}
	}
	return result
}

// InterceptedText is what the client receives in place of a response whose
// tool call was refused.
//
// Distinct from RefusalText, which says the request "was not sent to the
// model". Here it was: the model answered, and the answer was withheld. Reusing
// the tier-3 text would put a false statement in front of whoever debugs this.
//
// Deliberately generic. It names neither the tool nor the tier: the client is
// the party being refused, and either detail is a probe for the registry and
// the thresholds. Both go in the log and the audit row instead.
const InterceptedText = "The model's response requested an action that is not permitted for this session, so it was withheld."

// InterceptedRefusal replaces a response that asked for a forbidden tool.
//
// Shaped as a successful completion for the same reason StaticRefusal is: the
// client asked a question and is getting an answer, and handing an SDK an error
// body where it expects a completion turns a deliberate policy decision into
// what looks like a gateway fault.
//
// finish_reason is "stop", not "tool_calls". The client must not go looking for
// a tool_calls array that is deliberately absent.
//
// The whole response is replaced, not just the offending call. Dropping one
// call and relaying the rest would hand the agent a partial plan whose missing
// step it never learns about, and assistant text alongside a forbidden call is
// frequently narrating that call.
//
// It takes no list of the disallowed tools. Nothing here may use them, and a
// parameter that exists only to be ignored is an invitation for a later change
// to interpolate it into the text.
func InterceptedRefusal(model string, requestID uuid.UUID) ChatResponse {
	return refusalCompletion(model, requestID, InterceptedText)
}

// inspectableResponse reports whether an upstream response is one this gateway
// can check, and parses it if so.
//
// The STATUS code decides whether to relay. The content type never does: a 2xx
// event stream carries tool calls in its deltas, and waving it through because
// the header said "not JSON" is the fail-open answer. A non-JSON 2xx simply
// fails to parse and lands in the fail-closed case on its own.
//
//   - Non-2xx: a provider error. Relay verbatim. There is no tool call in a 429.
//     Returns (zero, false, nil).
//   - 2xx that is not a chat completion this gateway can fully read: fail
//     CLOSED. Returns an error. Three ways to land here:
//     1. the body does not unmarshal (SSE, `[]`, a string);
//     2. it unmarshals but has no choices (`{}`, `null`, `{"choices":[]}`);
//     3. a choice's finish_reason is "tool_calls" or "function_call" but that
//     choice has no tool calls this gateway can see — a call in a shape it
//     does not model, such as the legacy message.function_call. Checked
//     per choice: a readable call in one choice must not vouch for another.
//   - Otherwise: check it. Returns (parsed, true, nil).
//
// The trap in case 2: json.Unmarshal into ChatResponse succeeds on `{}` and
// `null`, leaving a zero value. "Parsed successfully" and "is a chat
// completion" are different claims, and zero choices reads as "no tool calls".
func inspectableResponse(resp *UpstreamResponse) (ChatResponse, bool, error) {
	// The status alone decides whether to relay. Reading Content-Type here
	// would let a 2xx event stream through uninspected.
	if resp.Status < http.StatusOK || resp.Status > 299 {
		return ChatResponse{}, false, nil
	}

	var parsed ChatResponse
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return ChatResponse{}, false, fmt.Errorf("upstream 2xx is not a chat completion: %w", err)
	}

	// Unmarshal accepts `{}` and `null` without complaint. Zero choices would
	// read as "no tool calls", so it is refused rather than trusted.
	if len(parsed.Choices) == 0 {
		return ChatResponse{}, false, errors.New("upstream 2xx is not a chat completion: no choices")
	}

	// Per choice, deliberately not via ToolCalls(): that flattens the whole
	// response, so a readable call in one choice would mask an unreadable one
	// in another.
	for _, c := range parsed.Choices {
		claimsCall := c.FinishReason == "tool_calls" || c.FinishReason == "function_call"
		if claimsCall && len(c.Message.ToolCalls) == 0 {
			return ChatResponse{}, false, fmt.Errorf(
				"upstream choice %d has finish_reason %q but no tool call this gateway can read",
				c.Index, c.FinishReason)
		}
	}

	return parsed, true, nil
}
