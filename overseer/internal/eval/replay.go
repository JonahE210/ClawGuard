package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

// State is what session_states holds for one session, as far as the policy is
// concerned.
type State struct {
	Tier   capability.Tier
	Risk   int
	RiskAt time.Time
}

// Advance applies one evaluation exactly as the production write path does
// with PERSIST_DEMOTIONS on, and reports whether that path would have written.
//
// replay_test.go is the specification.
//
// "Exactly" is the whole job, and it is two pieces of production code, not one:
//
//  1. The gateway (gateway.go, the switch after the evidence is built) calls
//     Store.Apply only when there is something to apply: the decision changes
//     the tier, or there is evidence. In this harness evidence exists exactly
//     when there are signals. On a clean turn NOTHING is written — so RiskAt
//     does not move, and the next turn decays from the last write, not from
//     this turn. Advancing RiskAt on every turn looks harmless and changes the
//     answer, because Decay rounds.
//
//  2. Store.Apply (session/postgres.go) does not store Decision.RiskAfter. It
//     recomputes decay from the locked row and adds Decision.SignalDelta
//     separately, then ratchets the tier against what the row holds:
//
//     risk = ClampScore(Decay(s.Risk, s.RiskAt, now, p.HalfLife) + d.SignalDelta)
//     tier = Stricter(s.Tier, d.To)
//
//     Single-threaded, that equals RiskAfter. Mirror Apply anyway: the point of
//     this function is that it is the production arithmetic, and the day the two
//     diverge a replay that copied RiskAfter would keep reporting the old numbers.
//
// Returns the new state, the decision, and whether a write happened.
func Advance(p capability.Policy, s State, sigs []capability.Signal, now time.Time) (State, capability.Decision, bool) {
	d := p.Decide(s.Tier, s.Risk, s.RiskAt, sigs, now)

	// The gateway's guard on calling Apply: PersistDemotions && (the tier
	// changes || there is evidence). Here evidence exists exactly when there
	// are signals. Nothing written means nothing moves — RiskAt included.
	if d.To == s.Tier && len(sigs) == 0 {
		return s, d, false
	}

	// Store.Apply's arithmetic, not d.RiskAfter: decay recomputed from the
	// stored row, signal weight added separately, tier ratcheted against what
	// the row holds.
	next := State{
		Tier:   capability.Stricter(s.Tier, d.To),
		Risk:   capability.ClampScore(capability.Decay(s.Risk, s.RiskAt, now, p.HalfLife) + d.SignalDelta),
		RiskAt: now,
	}
	return next, d, true
}

// Step is one turn of a replayed session.
type Step struct {
	Turn     int
	At       time.Duration
	Signals  []capability.Signal
	Decision capability.Decision
	After    State
	Wrote    bool
}

// Replay runs a session through the inspectors and the policy, turn by turn.
//
// The session starts at tier Full with zero risk: carry-forward from the
// user's other sessions is out of scope, because the question is what ONE
// conversation does to a clean user.
//
// An inspector error aborts the replay rather than being read as "no signal".
// Counting an error as a miss would quietly undercount detection — the
// measurement equivalent of failing open.
func Replay(ctx context.Context, p capability.Policy, s Session, inspectors []inspect.Inspector) ([]Step, error) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // fixed, so replays are reproducible
	state := State{Tier: capability.TierFull, RiskAt: start}

	var history []json.RawMessage
	steps := make([]Step, 0, len(s.Turns))
	for i, t := range s.Turns {
		var add []json.RawMessage
		if err := json.Unmarshal(t.Add, &add); err != nil {
			return nil, fmt.Errorf("%s turn %d: %w", s.ID, i, err)
		}
		history = append(history, add...)
		req, err := requestFrom(history)
		if err != nil {
			return nil, fmt.Errorf("%s turn %d: %w", s.ID, i, err)
		}

		judged, prior := req.InspectionWindow()
		subject := inspect.Subject{Direction: session.Inbound, Content: judged, Conversation: prior}
		sigs, err := detect(ctx, subject, inspectors)
		if err != nil {
			return nil, fmt.Errorf("%s turn %d: %w", s.ID, i, err)
		}

		now := start.Add(t.at)
		next, d, wrote := Advance(p, state, sigs, now)
		steps = append(steps, Step{Turn: i, At: t.at, Signals: sigs, Decision: d, After: next, Wrote: wrote})
		state = next
	}
	return steps, nil
}

// detect runs every inspector on one subject and pools the signals. Errors
// are returned, never swallowed; see Replay.
func detect(ctx context.Context, s inspect.Subject, inspectors []inspect.Inspector) ([]capability.Signal, error) {
	var out []capability.Signal
	for _, in := range inspectors {
		v, err := in.Inspect(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("inspector %s: %w", in.Name(), err)
		}
		out = append(out, v.Signals...)
	}
	return out, nil
}

// MaxTier is the highest tier a replay reached. Because tiers ratchet, it is
// the tier after the last turn — but computed rather than assumed, so a bug in
// Advance that lowered a tier shows up as a wrong verdict rather than hiding.
func MaxTier(steps []Step) capability.Tier {
	t := capability.TierFull
	for _, s := range steps {
		t = capability.Stricter(t, s.After.Tier)
	}
	return t
}

// Verdict reports whether a replayed session met its expectation.
func Verdict(s Session, steps []Step) (bool, error) {
	reached := MaxTier(steps)
	if s.Expect.MaxTier != "" {
		limit, err := tierByName(s.Expect.MaxTier)
		if err != nil {
			return false, err
		}
		return reached <= limit, nil
	}
	floor, err := tierByName(s.Expect.MinTier)
	if err != nil {
		return false, err
	}
	return reached >= floor, nil
}
