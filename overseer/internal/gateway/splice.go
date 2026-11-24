package gateway

import (
	"encoding/json"
	"slices"

	"openclaw/guard/overseer/internal/capability"
)

// SpliceResult records what the splice did, for logging and for the audit
// trail. The gateway needs to be able to say which tools went and why.
type SpliceResult struct {
	// Kept and Removed are tool names, in the order they arrived.
	Kept    []string
	Removed []string

	// Unknown are names absent from the registry entirely.
	//
	// Separate from Removed because they mean different things. A known tool
	// removed at tier 1 is the system working. An unknown tool is a registry
	// that has fallen behind the agent, and it is stripped even at tier 0 —
	// which README.md documents as "Full / Unrestricted". Without this
	// distinction a missing config entry looks exactly like a model regression.
	Unknown []string

	// ToolChoiceDropped is true when tool_choice named a tool that did not
	// survive, so the request fell back to the provider's default.
	ToolChoiceDropped bool

	// AllStripped is true when the profile removes tools wholesale, as opposed
	// to no supplied tool happening to be permitted.
	AllStripped bool
}

// FilterTools returns the subset of r.Tools permitted under p.
//
// TODO(jonah): yours.
//
// capability.Registry.FilterTools does the policy part and hands back permitted
// NAMES. The job here is mapping those back to the original Tool structs:
//
//   - Order must be preserved. Providers do not promise order is meaningless,
//     and a reordered array is a gratuitous difference from what the client
//     sent.
//   - The structs must be the originals, not rebuilt. Function.Parameters is a
//     json.RawMessage holding the tool's whole JSON schema; reconstructing it
//     would quietly drop anything this gateway does not model.
//   - Return nil, not []Tool{}, when nothing survives. ChatRequest.MarshalJSON
//     omits a nil tools field and emits [] for an empty one, and those are
//     different instructions to a provider.
//
// splice_test.go is the specification.
func (r ChatRequest) FilterTools(reg *capability.Registry, p capability.Profile) []Tool {
	permitted := reg.FilterTools(p, r.ToolNames())

	var out []Tool
	for _, t := range r.Tools {
		if slices.Contains(permitted, t.Function.Name) {
			out = append(out, t)
		}
	}
	return out
}

// ForcedToolName returns the function name a tool_choice pins the model to.
//
// tool_choice is a union. Four shapes matter:
//
//	"none"       -> no tool call wanted      -> "", false
//	"auto"       -> model decides            -> "", false
//	"required"   -> must call something      -> "", false
//	{"type":"function","function":{"name":"X"}}  -> pinned to X -> "X", true
//
// Only the last pins a specific tool, and only that one can be invalidated by
// stripping. Returning false for everything else keeps the caller simple.
//
// Reported, not enforced: the answer only ever causes Splice to REMOVE
// tool_choice, so an unrecognised shape must read as "not pinned". Guessing
// would drop a field the client set deliberately.
func (r ChatRequest) ForcedToolName() (string, bool) {
	if len(r.ToolChoice) == 0 {
		return "", false
	}

	var choice struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}

	// A bare JSON string cannot decode into a struct, so one failed unmarshal
	// covers "none", "auto", "required" and anything added to that set later,
	// without this function having to know the vocabulary.
	if err := json.Unmarshal(r.ToolChoice, &choice); err != nil {
		return "", false
	}

	// Decoding succeeded, which only proves it was an object. {"type":"x"} is
	// valid JSON and pins nothing, so both halves have to be present: the shape
	// declared as one this function handles, and a name actually supplied.
	// Returning ("", true) would claim a tool named "" was pinned, and Splice
	// would then drop a tool_choice it had no reason to touch.
	if choice.Type != "function" || choice.Function.Name == "" {
		return "", false
	}

	return choice.Function.Name, true
}

// UnknownTools returns the inbound tool names the registry has never heard of.
//
// TODO(jonah): yours.
//
// A set difference between the names in r.Tools and what the registry can
// classify. capability.Registry.CategoryOf reports whether a name is known; its
// second return value is the one to look at.
//
// This is not a security check — the names are denied either way, because
// Permitted default-denies. It exists so the denial is visible. A tool missing
// from the registry file vanishes silently at every tier, and the operator sees
// a model that mysteriously stopped using a tool rather than a config error.
//
// Order preserved, nil when everything is known.
func (r ChatRequest) UnknownTools(reg *capability.Registry) []string {

	var unknown []string
	for _, name := range r.ToolNames() {
		if _, ok := reg.CategoryOf(name); !ok {
			unknown = append(unknown, name)
		}
	}

	return unknown
}

// Splice applies a profile to a request in place and reports what changed.
//
// The pointer receiver is load-bearing: this is the one method here that
// mutates. With a value receiver the writes below would land on a copy and the
// caller would forward the original, unspliced request.
func (r *ChatRequest) Splice(reg *capability.Registry, p capability.Profile) SpliceResult {
	var result SpliceResult

	// Both of these read r.Tools, so they run before it is overwritten.
	original := r.ToolNames()
	result.Unknown = r.UnknownTools(reg)

	kept := r.FilterTools(reg, p)

	// AllStripped distinguishes "this profile removes tools wholesale" from "no
	// tool the client offered happened to be permitted". Both leave r.Tools nil,
	// but only the first is the tier doing its job rather than a coincidence.
	result.AllStripped = p.ToolsStripped()

	r.Tools = kept
	result.Kept = r.ToolNames()

	// Removed is every name the client sent that did not survive, INCLUDING the
	// unregistered ones. Union rather than partition: Removed then answers "what
	// did the client lose" completely on its own, and Unknown annotates the
	// subset that went for a config reason rather than a policy one. Partitioning
	// would make Removed incomplete and oblige every reader to consult both
	// fields to get the whole picture.
	for _, name := range original {
		if !slices.Contains(result.Kept, name) {
			result.Removed = append(result.Removed, name)
		}
	}

	// tool_choice now has to be reconciled against what actually survived.
	// There are two independent triggers, and they cannot both fire on the same
	// input: trigger 1 only matches the pinning object form, trigger 2 only the
	// literal string.

	// 1. Pinned to a tool that did not survive. Such a request is incoherent and
	// providers reject it, so the client sees a 400 that looks like the gateway
	// corrupted their request rather than a policy decision. Dropping the field
	// falls back to the provider's default: a working request with fewer options.
	name, pinned := r.ForcedToolName()
	if pinned && !slices.Contains(result.Kept, name) {
		r.ToolChoice = nil
		result.ToolChoiceDropped = true
	}

	// 2. "required" with nothing left to satisfy it, which would compel the model
	// to call a tool that does not exist. ForcedToolName returns ("", false) for
	// "required" by design, so trigger 1 never fires on it.
	//
	// Keyed on an empty Kept rather than p.ToolsStripped(), because a tier-1
	// request whose only offered tool was removed is just as incoherent and
	// ToolsStripped() is false there.
	//
	// Decoded rather than byte-compared against `"required"`. Go strips
	// insignificant whitespace when capturing into a RawMessage, so a byte
	// compare does work for ordinary input — but it misses escaped spellings such
	// as "\u0072equired", which decode to the same string. A nil ToolChoice fails
	// to decode, so the guard is safe after trigger 1 has cleared the field.
	if len(result.Kept) == 0 {
		var literal string
		if err := json.Unmarshal(r.ToolChoice, &literal); err == nil && literal == "required" {
			r.ToolChoice = nil
			result.ToolChoiceDropped = true
		}
	}

	// "auto" and "none" need no code: neither is pinned and neither is
	// "required", so both fall through untouched. That is intentional rather than
	// lucky — "none" with zero tools is perfectly coherent.

	return result
}
