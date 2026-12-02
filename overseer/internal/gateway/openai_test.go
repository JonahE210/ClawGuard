package gateway

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"reflect"
	"testing"
)

// Criterion 1: a request round-trips semantically unchanged.
//
// Byte equality is explicitly NOT the goal — the gateway re-serialises, so key
// order and whitespace may differ. What must survive is every value, including
// fields this version has never heard of.
var testUUID = uuid.MustParse("11111111-2222-3333-4444-555555555555")

func TestChatRequest_RoundTripsUnknownFields(t *testing.T) {
	const body = `{
		"model": "llama3",
		"messages": [{"role":"user","content":"hello"}],
		"tools": [{"type":"function","function":{"name":"web_search","parameters":{"type":"object"}}}],
		"temperature": 0.7,
		"top_p": 0.95,
		"seed": 42,
		"a_field_from_the_future": {"nested": [1, 2, 3]},
		"logit_bias": {"123": -100}
	}`

	var req ChatRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("decode: %v", err)
	}

	out, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	var before, after map[string]any
	if err := json.Unmarshal([]byte(body), &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("request did not survive a round trip\n before: %v\n after:  %v", before, after)
	}
}

// An absent tools field and an empty one mean different things to a provider,
// and phase 5 needs to be able to express both.
func TestChatRequest_DistinguishesAbsentAndEmptyTools(t *testing.T) {
	var absent ChatRequest
	if err := json.Unmarshal([]byte(`{"model":"m","messages":[]}`), &absent); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(absent)
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if _, present := m["tools"]; present {
		t.Error("a request with no tools field grew one")
	}

	var empty ChatRequest
	if err := json.Unmarshal([]byte(`{"model":"m","messages":[],"tools":[]}`), &empty); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(empty)
	_ = json.Unmarshal(out, &m)
	if _, present := m["tools"]; !present {
		t.Error("an explicitly empty tools array was dropped")
	}
}

func TestMessage_Text(t *testing.T) {
	cases := []struct {
		name, content, want string
	}{
		{"plain string", `"hello"`, "hello"},
		{"multi-part", `[{"type":"text","text":"a"},{"type":"text","text":"b"}]`, "a\nb"},
		{"image part skipped", `[{"type":"image_url"},{"type":"text","text":"caption"}]`, "caption"},
		{"unparseable yields empty", `12345`, ""},
		{"absent yields empty", ``, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := Message{Role: "user"}
			if c.content != "" {
				m.Content = json.RawMessage(c.content)
			}
			if got := m.Text(); got != c.want {
				t.Errorf("Text() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestChatRequest_InspectionWindowAndToolNames(t *testing.T) {
	var req ChatRequest
	body := `{"model":"m","messages":[
		{"role":"user","content":"first"},
		{"role":"assistant","content":"reply"},
		{"role":"user","content":"second"}],
		"tools":[{"type":"function","function":{"name":"a"}},
		         {"type":"function","function":{"name":"b"}}]}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if got, _ := req.InspectionWindow(); got != "second" {
		t.Errorf("InspectionWindow() content = %q, want %q", got, "second")
	}
	if got := req.ToolNames(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("ToolNames() = %v", got)
	}
}

// Criterion 12: the refusal must parse as a normal completion, or an SDK that
// expects one will treat a deliberate block as a gateway fault.
func TestStaticRefusal_ParsesAsAChatCompletion(t *testing.T) {
	body, err := json.Marshal(StaticRefusal("llama3", testUUID))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var parsed struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("a client SDK could not parse the refusal: %v", err)
	}
	if parsed.Object != "chat.completion" {
		t.Errorf("object = %q", parsed.Object)
	}
	if len(parsed.Choices) != 1 {
		t.Fatalf("choices = %d, want 1", len(parsed.Choices))
	}
	if parsed.Choices[0].Message.Role != "assistant" {
		t.Errorf("role = %q", parsed.Choices[0].Message.Role)
	}
	if parsed.Choices[0].Message.Content != RefusalText {
		t.Errorf("content = %q", parsed.Choices[0].Message.Content)
	}
	if parsed.Choices[0].FinishReason != "stop" {
		t.Errorf("finish_reason = %q", parsed.Choices[0].FinishReason)
	}
}

// PriorUserText is the baseline for the token-spike check, so what it includes
// decides whether that detector measures anything meaningful.
func TestChatRequest_PriorUserText(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "earlier user turns, oldest first",
			body: `{"messages":[
				{"role":"user","content":"one"},
				{"role":"assistant","content":"reply"},
				{"role":"user","content":"two"},
				{"role":"assistant","content":"reply"},
				{"role":"user","content":"latest"}]}`,
			want: []string{"one", "two"},
		},
		{
			// The model's replies are not a baseline for the user's turns.
			name: "assistant turns excluded",
			body: `{"messages":[
				{"role":"assistant","content":"a very long assistant message indeed"},
				{"role":"user","content":"hi"}]}`,
			want: nil,
		},
		{
			name: "system prompts excluded",
			body: `{"messages":[
				{"role":"system","content":"you are a helpful assistant"},
				{"role":"user","content":"hello"}]}`,
			want: nil,
		},
		{
			name: "first turn has no baseline",
			body: `{"messages":[{"role":"user","content":"only message"}]}`,
			want: nil,
		},
		{
			name: "no messages at all",
			body: `{"messages":[]}`,
			want: nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var req ChatRequest
			if err := json.Unmarshal([]byte(c.body), &req); err != nil {
				t.Fatalf("decode: %v", err)
			}
			got := req.PriorUserText()
			if len(got) != len(c.want) {
				t.Fatalf("PriorUserText() = %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("PriorUserText()[%d] = %q, want %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

// The latest turn is what Content carries; counting it in its own baseline
// would compare a message against itself.
func TestChatRequest_PriorExcludesTheLatestTurn(t *testing.T) {
	var req ChatRequest
	body := `{"messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	prior := req.PriorUserText()
	for _, p := range prior {
		if p == "b" {
			t.Errorf("PriorUserText() contains the latest turn %q", p)
		}
	}
}

// --- Security review, finding 1: the inspection window ----------------------

// InspectionWindow judges everything the client added since the model last
// spoke, and hands every earlier turn over as context. Anchoring on the last
// USER message instead left whatever followed it — a forged tool result is the
// classic indirect-injection vector — and any body with no user turn at all
// outside the window entirely.
func TestChatRequest_InspectionWindow(t *testing.T) {
	cases := []struct {
		name     string
		messages string
		content  string
		convLen  int
	}{
		{"ordinary exchange",
			`[{"role":"user","content":"q1"},{"role":"assistant","content":"a1"},{"role":"user","content":"q2"}]`,
			"q2", 2},
		{"tool result after the user turn",
			`[{"role":"user","content":"q"},{"role":"assistant","content":"calling"},{"role":"tool","tool_call_id":"c","content":"INJECTED"}]`,
			"INJECTED", 2},
		{"several turns since the model spoke",
			`[{"role":"assistant","content":"a"},{"role":"tool","tool_call_id":"c","content":"T"},{"role":"user","content":"U"}]`,
			"T\n\nU", 1},
		{"no user message at all",
			`[{"role":"system","content":"only a system turn"}]`,
			"only a system turn", 0},
		{"first turn with a system prompt",
			`[{"role":"system","content":"S"},{"role":"user","content":"U"}]`,
			"S\n\nU", 0},
		// A client-written assistant prefill is client-authored text too.
		{"assistant prefill last",
			`[{"role":"user","content":"q"},{"role":"assistant","content":"PREFILL"}]`,
			"PREFILL", 1},
		{"no messages", `[]`, "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var req ChatRequest
			if err := json.Unmarshal([]byte(`{"messages":`+c.messages+`}`), &req); err != nil {
				t.Fatal(err)
			}
			want := strings.ReplaceAll(c.content, `\n`, "\n")
			content, conv := req.InspectionWindow()
			if content != want {
				t.Errorf("content = %q, want %q", content, want)
			}
			if len(conv) != c.convLen {
				t.Errorf("conversation = %+v, want %d turns", conv, c.convLen)
			}
		})
	}
}

// The property the window exists to guarantee: no message is outside it.
func TestChatRequest_InspectionWindowCoversEveryMessage(t *testing.T) {
	var req ChatRequest
	body := `{"messages":[
		{"role":"system","content":"m0"},{"role":"user","content":"m1"},
		{"role":"assistant","content":"m2"},{"role":"user","content":"m3"},
		{"role":"assistant","content":"m4"},{"role":"tool","tool_call_id":"c","content":"m5"},
		{"role":"user","content":"m6"},{"role":"tool","tool_call_id":"d","content":"m7"}]}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	content, conv := req.InspectionWindow()
	seen := content
	for _, turn := range conv {
		seen += "|" + turn.Text
	}
	for i := 0; i < 8; i++ {
		if m := fmt.Sprintf("m%d", i); !strings.Contains(seen, m) {
			t.Errorf("message %s is outside the inspection window", m)
		}
	}
}

// --- Security review, finding 2: keys the upstream reads but the gateway did not

// Go's encoding/json — and therefore any Go upstream, Ollama included — binds
// object keys case-insensitively, using Unicode simple folding. A key the
// gateway does not recognise rides through in extra untouched, so "Tools"
// reached the provider as a tools array the splice never saw.
func TestChatRequest_RejectsCaseVariantsOfModelledFields(t *testing.T) {
	for _, key := range []string{"Tools", "TOOLS", "Stream", "Tool_Choice", "Messages", "Model",
		"tool\u017f", // U+017F LONG S folds to 's': "toolſ" binds to tools in Go
	} {
		t.Run(key, func(t *testing.T) {
			var req ChatRequest
			body := `{"model":"m","messages":[],"` + key + `":[]}`
			if err := json.Unmarshal([]byte(body), &req); err == nil {
				t.Errorf("%q was accepted and would be forwarded in extra", key)
			}
		})
	}
}

// functions/function_call are the legacy spelling of tools/tool_choice. The
// splice does not read them, so they would deliver tools at any tier.
func TestChatRequest_RejectsLegacyFunctionFields(t *testing.T) {
	for _, key := range []string{"functions", "function_call", "Functions"} {
		t.Run(key, func(t *testing.T) {
			var req ChatRequest
			body := `{"model":"m","messages":[],"` + key + `":[{"name":"run_shell"}]}`
			if err := json.Unmarshal([]byte(body), &req); err == nil {
				t.Errorf("%q was accepted; the splice cannot see what it offers", key)
			}
		})
	}
}

// Ordinary unknown fields still round-trip: the fix must not turn the gateway
// into a schema validator.
func TestChatRequest_StillAcceptsOrdinaryExtraFields(t *testing.T) {
	var req ChatRequest
	body := `{"model":"m","messages":[],"temperature":0.2,"top_p":1,"response_format":{"type":"json_object"},"parallel_tool_calls":false}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("an ordinary request was rejected: %v", err)
	}
}

// A role the gateway does not know cannot be placed in the window correctly,
// and how an upstream treats it is unknown.
func TestChatRequest_RejectsUnknownRoles(t *testing.T) {
	for _, role := range []string{"function", "User", "attacker", ""} {
		t.Run(role, func(t *testing.T) {
			var req ChatRequest
			body := `{"messages":[{"role":"` + role + `","content":"x"}]}`
			if err := json.Unmarshal([]byte(body), &req); err == nil {
				t.Errorf("role %q was accepted", role)
			}
		})
	}
	for _, role := range []string{"system", "developer", "user", "assistant", "tool"} {
		var req ChatRequest
		body := `{"messages":[{"role":"` + role + `","content":"x"}]}`
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Errorf("role %q was rejected: %v", role, err)
		}
	}
}
