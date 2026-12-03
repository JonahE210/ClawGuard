package gateway

import (
	"encoding/json"
	"slices"
	"time"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

// violationsFrom turns one inspection into the rows that record it.
//
// One row per signal, because violation_source is a single value and an
// inspector can report findings from more than one source. One row per failed
// inspector, so a later reader can tell "this prompt had no semantic verdict
// because the gate was down" from "because it was clean" — a distinction that
// decides whether a corpus row is usable at all.
//
// Clean verdicts are recorded only while capturing. A false-positive rate
// cannot be computed from positives alone, so the negatives have to exist; but
// writing a row per inspector per request forever is a permanent cost for a
// bounded exercise.
//
// Both directions use it. Inbound passes the proposed tier change as extra, so
// shadow mode records the counterfactual; outbound passes nil, because nothing
// outbound proposes one.
func violationsFrom(
	outcome inspect.Outcome,
	redacted inspect.Redacted,
	dir session.Direction,
	capture bool,
	extra map[string]any,
) []session.Violation {
	var out []session.Violation

	base := func(src capability.Source, meta map[string]any) session.Violation {
		v := session.Violation{
			Direction:      dir,
			Source:         src,
			ContentSHA256:  redacted.SHA256,
			ContentPreview: redacted.Preview,
		}
		if capture {
			v.RawContent = redacted.Raw
			v.RawContentExpiresAt = redacted.ExpiresAt
		}
		for k, val := range extra {
			meta[k] = val
		}
		if b, err := json.Marshal(meta); err == nil {
			v.Metadata = b
		}
		return v
	}

	for _, res := range outcome.Results {
		common := func() map[string]any {
			return map[string]any{
				"inspector":   res.Inspector,
				"mode":        res.Mode.String(),
				"duration_ms": res.Duration.Seconds() * 1000,
			}
		}

		switch {
		case res.Err != nil:
			m := common()
			m["error"] = res.Err.Error()
			m["timed_out"] = res.TimedOut
			out = append(out, base(capability.Source(res.Inspector), m))

		case len(res.Signals) > 0:
			for _, sig := range res.Signals {
				m := common()
				m["code"] = sig.Code
				m["weight"] = sig.Weight
				m["confidence"] = sig.Confidence.String()
				v := base(sig.Source, m)
				v.LlamaGuardCode = llamaGuardCode(sig)
				out = append(out, v)
			}

		case capture:
			m := common()
			m["clean"] = true
			out = append(out, base(capability.Source(res.Inspector), m))
		}
	}
	return out
}

// llamaGuardCode fills the denormalised taxonomy column, which only applies to
// the one detector that has a taxonomy. Everything else carries its code in
// metadata, which is the uniform path.
func llamaGuardCode(sig capability.Signal) string {
	if sig.Source == capability.SourceLlamaGuard {
		return sig.Code
	}
	return ""
}

// redactFor builds the durable record of the inspected content.
func redactFor(content string, capture bool, retention time.Duration) inspect.Redacted {
	return inspect.Redact(content, capture, retention, time.Now())
}

// toolValidatorViolations records tool names the registry could not classify.
//
// One row per name, so "which tools are missing from the registry" is a query
// rather than a metadata scan. They share the request's content fingerprint
// with every other row from the same turn, because the finding is about this
// request; what makes them distinct is the name, which goes in Metadata.
//
// Unknown tools only. A known tool removed because the tier disallows it is the
// system working as designed and needs no violation row — the splice is already
// logged. An unknown tool is a registry that has fallen behind the agent, it is
// stripped at every tier including Full, and without a row it presents as a
// model that mysteriously stopped using a tool.
//
// Note the direction: INBOUND. The same source serves phase 6's outbound
// tool_call interception, and direction is what tells the two apart.
func toolValidatorViolations(
	result SpliceResult,
	redacted inspect.Redacted,
	decision capability.Decision,
	storedTier capability.Tier,
	persisted bool,
	capture bool,
) []session.Violation {
	if len(result.Unknown) == 0 {
		return nil
	}

	out := make([]session.Violation, 0, len(result.Unknown))
	for _, name := range result.Unknown {
		v := session.Violation{
			Direction:      session.Inbound,
			Source:         capability.SourceToolValidator,
			ContentSHA256:  redacted.SHA256,
			ContentPreview: redacted.Preview,
		}
		if capture {
			v.RawContent = redacted.Raw
			v.RawContentExpiresAt = redacted.ExpiresAt
		}
		meta := map[string]any{
			"tool":          name,
			"reason":        "not in tool registry",
			"stripped_at":   storedTier.String(),
			"proposed_from": storedTier.String(),
			"proposed_to":   decision.To.String(),
			"persisted":     persisted,
		}
		if b, err := json.Marshal(meta); err == nil {
			v.Metadata = b
		}
		out = append(out, v)
	}
	return out
}

// outboundViolations records a response the gateway withheld.
//
// OUTBOUND TOOL_VALIDATOR, the same source as the inbound unknown-tool rows;
// direction is what tells "the registry fell behind the agent" from "the model
// called something it may not". One row per disallowed name, for the same
// reason as inbound: which tools get intercepted should be a query.
//
// An unreadable response gets one row with no tool name, because there is no
// name to give — that is the whole problem with it.
//
// The fingerprint is of the upstream body, not the user's prompt: the thing
// being recorded is what the model said. No proposed_from/proposed_to, because
// nothing outbound proposes a tier change.
func outboundViolations(
	checked OutboundResult,
	readErr error,
	upstreamStatus int,
	redacted inspect.Redacted,
	effective capability.Tier,
	capture bool,
) []session.Violation {
	row := func(meta map[string]any) session.Violation {
		v := session.Violation{
			Direction:      session.Outbound,
			Source:         capability.SourceToolValidator,
			ContentSHA256:  redacted.SHA256,
			ContentPreview: redacted.Preview,
		}
		if capture {
			v.RawContent = redacted.Raw
			v.RawContentExpiresAt = redacted.ExpiresAt
		}
		meta["enforced_at"] = effective.String()
		meta["intercepted"] = true
		if b, err := json.Marshal(meta); err == nil {
			v.Metadata = b
		}
		return v
	}

	if readErr != nil {
		return []session.Violation{row(map[string]any{
			"reason":          "unreadable upstream response",
			"error":           readErr.Error(),
			"upstream_status": upstreamStatus,
		})}
	}

	out := make([]session.Violation, 0, len(checked.Disallowed))
	for _, name := range checked.Disallowed {
		reason := "not permitted at this tier"
		unknown := slices.Contains(checked.Unknown, name)
		if unknown {
			reason = "not in tool registry"
		}
		out = append(out, row(map[string]any{
			"tool":    name,
			"reason":  reason,
			"unknown": unknown,
		}))
	}
	return out
}

// proposedChange is the inbound counterfactual: what WOULD have happened, when
// nothing did. The applied_downgrade columns stay NULL on the log-only path, so
// without this in metadata shadow mode records nothing useful.
func proposedChange(decision capability.Decision, storedTier capability.Tier, persisted bool) map[string]any {
	return map[string]any{
		"proposed_from": storedTier.String(),
		"proposed_to":   decision.To.String(),
		"persisted":     persisted,
	}
}
