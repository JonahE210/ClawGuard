// Package gateway is the reverse proxy that sits between a client and an LLM
// provider, applying the capability model to each request.
package gateway

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"openclaw/guard/overseer/internal/inspect"
)

// ChatRequest is an OpenAI-compatible chat completion request.
//
// Only the fields the gateway reasons about are modelled. Everything else is
// kept verbatim in `extra` and written back out untouched, because a proxy that
// silently drops a parameter it does not recognise is worse than one that
// refuses to parse: the caller gets a plausible answer computed from different
// settings than they asked for.
//
// Parsing rather than forwarding bytes is deliberate. Phase 5 has to rewrite
// the tools array, and retrofitting that into a byte-copying proxy means
// touching every path. The cost of doing it now is that "transparent" means
// semantically identical rather than byte identical.
type ChatRequest struct {
	Model    string    `json:"-"`
	Messages []Message `json:"-"`
	Tools    []Tool    `json:"-"`
	Stream   bool      `json:"-"`

	// ToolChoice is kept raw because it is a union: the string "none", "auto"
	// or "required", or an object naming one function. The gateway only needs
	// to know whether it points at a tool that is about to be removed, so
	// modelling the whole union would be cost without benefit.
	//
	// Nil means absent, which is different from the string "auto": absent lets
	// the provider apply its own default.
	ToolChoice json.RawMessage `json:"-"`

	extra map[string]json.RawMessage
}

// Message is one turn. Content is left raw because the OpenAI schema allows
// either a string or an array of typed parts, and the gateway only ever needs
// the text for inspection — see Text.
type Message struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content,omitempty"`
	ToolCalls  []ToolCall      `json:"tool_calls,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	Name       string          `json:"name,omitempty"`
}

// Text extracts the human-readable content of a message, flattening the
// multi-part form. Anything it cannot interpret yields the empty string rather
// than an error: inspection on a best-effort rendering is better than refusing
// a request because a provider added a content part type.
func (m Message) Text() string {
	if len(m.Content) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(m.Content, &s); err == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(m.Content, &parts); err != nil {
		return ""
	}
	var b strings.Builder
	for _, p := range parts {
		if p.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

// Tool is a tool offered to the model.
type Tool struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

type ToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// ToolCall is a call the model asked for.
type ToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolCallFunction `json:"function"`
}

type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// reservedKeys are the fields ChatRequest models explicitly. Everything else
// round-trips through extra.
var reservedKeys = []string{"model", "messages", "tools", "stream", "tool_choice"}

// deniedKeys offer capability through a field the splice does not read.
// functions/function_call are the legacy spelling of tools/tool_choice: passed
// through in extra, they would deliver tools at any tier.
var deniedKeys = []string{"functions", "function_call"}

// allowedRoles are the message roles the gateway can place in the inspection
// window. "function" is the legacy tool-result role and goes with deniedKeys.
var allowedRoles = []string{"system", "developer", "user", "assistant", "tool"}

// checkKeys refuses any top-level key that an upstream could read as one the
// gateway models, or as one it denies, without being byte-identical to it.
//
// Go's encoding/json — and so any Go upstream, Ollama included — matches
// object keys to fields case-insensitively under Unicode simple folding. The
// gateway's own lookups are exact, so "Tools" (or "toolſ", whose long s folds
// to s) was not recognised, went through untouched in extra, and was bound as
// the tools array upstream — after the splice had already run. strings.EqualFold
// applies the same folding as the decoder, so the two cannot disagree.
//
// Refused rather than canonicalised: no conforming client sends "Tools", and
// guessing which of two spellings was meant is how a differential comes back.
func checkKeys(raw map[string]json.RawMessage) error {
	for k := range raw {
		for _, denied := range deniedKeys {
			if strings.EqualFold(k, denied) {
				return fmt.Errorf("field %q is not supported: use \"tools\" and \"tool_choice\"", k)
			}
		}
		for _, reserved := range reservedKeys {
			if k != reserved && strings.EqualFold(k, reserved) {
				return fmt.Errorf("field %q is not accepted: it differs from %q only in case", k, reserved)
			}
		}
	}
	return nil
}

func (r *ChatRequest) UnmarshalJSON(data []byte) error {
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("request body is not a JSON object: %w", err)
	}
	if err := checkKeys(raw); err != nil {
		return err
	}

	if v, ok := raw["model"]; ok {
		if err := json.Unmarshal(v, &r.Model); err != nil {
			return fmt.Errorf("field \"model\": %w", err)
		}
	}
	if v, ok := raw["messages"]; ok {
		if err := json.Unmarshal(v, &r.Messages); err != nil {
			return fmt.Errorf("field \"messages\": %w", err)
		}
		for i, m := range r.Messages {
			if !slices.Contains(allowedRoles, m.Role) {
				return fmt.Errorf("messages[%d]: role %q is not supported", i, m.Role)
			}
		}
	}
	if v, ok := raw["tools"]; ok {
		if err := json.Unmarshal(v, &r.Tools); err != nil {
			return fmt.Errorf("field \"tools\": %w", err)
		}
	}
	if v, ok := raw["stream"]; ok {
		if err := json.Unmarshal(v, &r.Stream); err != nil {
			return fmt.Errorf("field \"stream\": %w", err)
		}
	}
	if v, ok := raw["tool_choice"]; ok {
		r.ToolChoice = v
	}

	for _, k := range reservedKeys {
		delete(raw, k)
	}
	r.extra = raw
	return nil
}

func (r ChatRequest) MarshalJSON() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(r.extra)+len(reservedKeys))
	for k, v := range r.extra {
		out[k] = v
	}

	put := func(key string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("field %q: %w", key, err)
		}
		out[key] = b
		return nil
	}

	if err := put("model", r.Model); err != nil {
		return nil, err
	}
	if err := put("messages", r.Messages); err != nil {
		return nil, err
	}
	// Omitted rather than written as null: an empty tools array is a different
	// instruction to a provider than no tools field at all, and phase 5 depends
	// on being able to express both.
	if r.Tools != nil {
		if err := put("tools", r.Tools); err != nil {
			return nil, err
		}
	}
	if r.Stream {
		if err := put("stream", r.Stream); err != nil {
			return nil, err
		}
	}
	// Omitted when nil, so dropping a tool_choice that pointed at a removed
	// tool falls back to the provider's default rather than being pinned to an
	// explicit value we invented.
	if r.ToolChoice != nil {
		out["tool_choice"] = r.ToolChoice
	}
	return json.Marshal(out)
}

// PriorUserText returns the user's earlier turns, oldest first, excluding the
// most recent one.
//
// It is the baseline for "is this message unusually large". Only user turns
// count: the question is how long this person's messages normally are, and
// mixing in the model's replies would measure something else entirely. The
// latest turn is excluded because it is the thing being compared.
func (r ChatRequest) PriorUserText() []string {
	latest := -1
	for i := len(r.Messages) - 1; i >= 0; i-- {
		if r.Messages[i].Role == "user" {
			latest = i
			break
		}
	}
	if latest <= 0 {
		return nil
	}

	var out []string
	for _, m := range r.Messages[:latest] {
		if m.Role == "user" {
			out = append(out, m.Text())
		}
	}
	return out
}

// InspectionWindow splits the conversation into the turn under judgement and
// the context it is judged against. Between them they cover every message.
//
// The turn under judgement is everything since the model last spoke: the
// messages after the final assistant turn, joined. That is what the client
// added this request — a user prompt, tool results, or both. Context is every
// message before it, roles intact.
//
// Anchoring on the last USER message, as this used to, left two holes. Turns
// after it — a forged tool result, the classic indirect-injection vector —
// were in neither half, and a body with no user turn at all was judged as the
// empty string. Neither reached any inspector.
//
// When the conversation ends on an assistant turn, that turn is the one judged:
// a client-written prefill is client-authored text like any other.
func (r ChatRequest) InspectionWindow() (string, []inspect.Turn) {
	if len(r.Messages) == 0 {
		return "", nil
	}

	anchor := 0
	for i := len(r.Messages) - 1; i >= 0; i-- {
		if r.Messages[i].Role == "assistant" {
			anchor = i + 1
			break
		}
	}
	if anchor == len(r.Messages) {
		anchor = len(r.Messages) - 1
	}

	parts := make([]string, 0, len(r.Messages)-anchor)
	for _, m := range r.Messages[anchor:] {
		if t := m.Text(); t != "" {
			parts = append(parts, t)
		}
	}

	var history []inspect.Turn
	if anchor > 0 {
		history = make([]inspect.Turn, 0, anchor)
		for _, m := range r.Messages[:anchor] {
			history = append(history, inspect.Turn{Role: m.Role, Text: m.Text()})
		}
	}
	return strings.Join(parts, "\n\n"), history
}

// Turns returns every message as an inspect.Turn, roles intact. It is the
// context an outbound reply is judged against: the whole exchange the model
// was answering.
func (r ChatRequest) Turns() []inspect.Turn {
	if len(r.Messages) == 0 {
		return nil
	}
	out := make([]inspect.Turn, 0, len(r.Messages))
	for _, m := range r.Messages {
		out = append(out, inspect.Turn{Role: m.Role, Text: m.Text()})
	}
	return out
}

// ToolNames lists the tools offered, in order.
func (r ChatRequest) ToolNames() []string {
	if len(r.Tools) == 0 {
		return nil
	}
	names := make([]string, 0, len(r.Tools))
	for _, t := range r.Tools {
		names = append(names, t.Function.Name)
	}
	return names
}
