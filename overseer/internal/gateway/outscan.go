package gateway

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

// Output-text scanning: evidence only.
//
// The phase-6 rule is that deterministic checks enforce and probabilistic
// checks observe. The tool-call allowlist is deterministic — a name is in the
// registry for this tier or it is not — so it withholds. Judging the reply's
// TEXT means the heuristics and Llama Guard, both of which have false-positive
// rates nobody has measured yet, so they only record. Withholding an answer on
// their say-so would refuse real users on the strength of uncalibrated numbers,
// the same reason PersistDemotions is off.
//
// Three consequences follow from "evidence only", and each is deliberate:
//
//   - It runs after the response is written. Nothing it finds can change what
//     the client receives, so making the client wait for it would be pure cost.
//   - It never feeds the decision or the floor. An outbound inspector that is
//     down is not a reason to restrict anyone; every inspector runs in shadow.
//   - It is bounded, and drops rather than queues. See scanOutbound.

// AssistantText joins the text of every choice, so a second choice cannot hold
// what the first one does not — the same rule ToolCalls follows.
func (r ChatResponse) AssistantText() string {
	parts := make([]string, 0, len(r.Choices))
	for _, c := range r.Choices {
		if t := c.Message.Text(); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n\n")
}

// scanOutbound runs every configured inspector over a relayed reply, in the
// background, and records what they find as OUTBOUND rows.
//
// Bounded because the inference service is shared. Llama Guard also serves
// the inbound gate, which fails CLOSED: if unbounded output scans saturated it,
// inbound requests would start timing out and every user would be floored to
// quarantine. A scan that cannot get a slot is skipped and logged instead.
// Dropping evidence is acceptable; degrading enforcement is not.
func (g *Gateway) scanOutbound(log *slog.Logger, sessionID, requestID uuid.UUID, history []inspect.Turn, text string) {
	if text == "" || len(g.d.Inspectors) == 0 {
		return // a pure tool-call reply has no text, and the calls were checked already
	}

	select {
	case g.slots <- struct{}{}:
	default:
		log.Warn("outbound scan skipped", "reason", "at capacity", "limit", cap(g.slots))
		return
	}

	g.scans.Add(1)
	go func() {
		defer g.scans.Done()
		defer func() { <-g.slots }()

		// Not the request context: that is cancelled the moment the handler
		// returns, which is before this goroutine has done anything. The extra
		// time beyond the inspection budget is for the evidence write.
		ctx, cancel := context.WithTimeout(context.Background(), g.d.InspectBudget+5*time.Second)
		defer cancel()

		outcome := inspect.RunInspectors(ctx, g.d.InspectBudget, capability.TierFull,
			inspect.Subject{
				SessionID:    sessionID,
				RequestID:    requestID,
				Direction:    session.Outbound,
				Content:      text,
				Conversation: history,
			},
			shadowed(g.d.Inspectors)...)

		redacted := redactFor(text, g.d.CaptureRawContent, g.d.RawContentRetention)
		vs := violationsFrom(outcome, redacted, session.Outbound, g.d.CaptureRawContent, nil)

		signals := 0
		for _, res := range outcome.Results {
			signals += len(res.Signals)
		}
		log.Info("outbound scan finished", "signals", signals, "violations", len(vs))

		if len(vs) == 0 {
			return
		}
		if err := g.d.Sessions.Record(ctx, sessionID, requestID, vs); err != nil {
			log.Error("recording outbound scan failed", "violations", len(vs), "err", err)
		}
	}()
}

// shadowed returns the inspectors with every enforcing one demoted to shadow.
// ModeOff stays off: an operator who disabled an inspector meant both ways.
func shadowed(in []inspect.Registered) []inspect.Registered {
	out := make([]inspect.Registered, 0, len(in))
	for _, r := range in {
		if r.Mode == inspect.ModeOff {
			continue
		}
		r.Mode = inspect.ModeShadow
		out = append(out, r)
	}
	return out
}

// Drain waits for outbound scans that are still running, so evidence for the
// last responses before shutdown is written rather than abandoned. Call it
// after the HTTP server has stopped accepting requests.
func (g *Gateway) Drain(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		g.scans.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
