package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"openclaw/guard/overseer/internal/auth"
	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

// HeaderRequestID is echoed on every response, including errors, so any
// behaviour a user reports can be found in the logs.
const HeaderRequestID = "X-Request-Id"

// HeaderSessionID carries the session a client wishes to continue.
//
// A client-supplied id is safe here only because of two guarantees established
// in phase 2: session.LoadOrCreate rejects a session belonging to another user,
// and a brand-new session inherits carried-forward risk. Rotating the header
// therefore buys an attacker nothing. Without both, this header would be the
// bypass.
const HeaderSessionID = "X-Session-Id"

// Deps are the gateway's collaborators.
type Deps struct {
	Auth     auth.Authenticator
	Sessions session.Store
	Registry *capability.Registry
	Policy   capability.Policy
	Upstream *Upstream
	Log      *slog.Logger

	// Inspectors run on every inbound request, each with the authority its
	// Mode grants. Empty until phase 4 supplies implementations.
	Inspectors []inspect.Registered

	// InspectBudget covers the whole inspection phase, not each inspector.
	// The outbound scan gets the same budget.
	InspectBudget time.Duration

	// OutboundScanLimit caps concurrent outbound scans; a response arriving
	// while every slot is busy is relayed unscanned and the skip is logged.
	// Zero means the default of 4. See scanOutbound for why it is bounded.
	OutboundScanLimit int

	// UnavailableFloor is applied when an inspector cannot answer. It restricts
	// the request in hand and is never persisted.
	UnavailableFloor capability.Tier

	// PersistDemotions controls whether a signal-driven demotion is WRITTEN to
	// session_states. It does not control whether an existing tier is honoured.
	//
	// That distinction is the whole reason for the name. A session can already
	// be restricted — carried forward from earlier, or floored because an
	// inspector is unreachable — and those facts are true regardless of this
	// flag. Gating enforcement on it would mean a quarantined session gets full
	// tool access back the moment someone turns persistence off to recalibrate,
	// and the floor would stop meaning anything at all.
	//
	// False — the default — records evidence and leaves the session alone. The
	// thresholds are placeholders until a corpus can say what the
	// false-positive rate is, and a false positive restricts a real person, so
	// detection ships before persistence does.
	//
	// The zero value being "do not persist" is the one place in this codebase
	// where the permissive default is correct: writing demotions from
	// uncalibrated thresholds harms users, while not writing them only delays
	// protection that does not work yet.
	PersistDemotions bool

	// CaptureRawContent stores the inspected text verbatim and records clean
	// verdicts as well as findings. Both are needed to build an evaluation
	// corpus; neither is wanted permanently.
	CaptureRawContent bool

	// RawContentRetention stamps an expiry on captured text. Raw content is
	// never written without one.
	RawContentRetention time.Duration

	// LightweightModel serves sessions at TierQuarantined, replacing whatever
	// model the client asked for. Required: tier 2 is reachable on any
	// inspector failure via UnavailableFloor, so a gateway without one could
	// hand a quarantined session the full model.
	LightweightModel string
}

type Gateway struct {
	d Deps

	// scans tracks outbound scans still running after their response was
	// sent, so Drain can wait for them on shutdown. slots bounds how many run
	// at once; see scanOutbound.
	scans sync.WaitGroup
	slots chan struct{}
}

func New(d Deps) (*Gateway, error) {
	switch {
	case d.Auth == nil:
		return nil, errors.New("gateway: Auth is required")
	case d.Sessions == nil:
		return nil, errors.New("gateway: Sessions is required")
	case d.Upstream == nil:
		return nil, errors.New("gateway: Upstream is required")
	case d.Registry == nil:
		return nil, errors.New("gateway: Registry is required")
	case d.LightweightModel == "":
		// Fail closed at boot rather than at the first quarantined request.
		// There is no safe fallback: forwarding the client's model would give
		// a quarantined session the full one, and guessing a name would turn
		// every tier-2 request into an upstream error.
		return nil, errors.New("gateway: LightweightModel is required")
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.InspectBudget <= 0 {
		d.InspectBudget = 2 * time.Second
	}
	if d.OutboundScanLimit <= 0 {
		d.OutboundScanLimit = 4
	}
	if d.Policy.Thresholds == (capability.Thresholds{}) {
		// A zero Policy puts every threshold at zero, so TierFor returns
		// TierBlocked for any score at all and every request is refused. That
		// fails closed, but as a total outage with no explanation.
		d.Policy = capability.DefaultPolicy()
	}
	if !d.UnavailableFloor.Valid() {
		// Fail closed: an unset floor must not mean "no restriction".
		d.UnavailableFloor = capability.TierQuarantined
	}
	return &Gateway{d: d, slots: make(chan struct{}, d.OutboundScanLimit)}, nil
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", g.handleChat)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

func (g *Gateway) handleChat(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.New()
	w.Header().Set(HeaderRequestID, requestID.String())
	log := g.d.Log.With("request_id", requestID)

	user, err := g.d.Auth.WhoIs(r)
	if err != nil {
		// Deliberately uniform: "no credentials" and "bad credentials" produce
		// the same response, so the endpoint is not an oracle for which tokens
		// exist. The distinction is in the log, where only an operator sees it.
		log.Info("rejected", "reason", "authentication", "err", err)
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	log = log.With("user", user.ID, "identity_verified", user.Verified)

	var req ChatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&req); err != nil {
		log.Info("rejected", "reason", "malformed body", "err", err)
		writeError(w, http.StatusBadRequest, "request body is not a valid chat completion: "+err.Error())
		return
	}

	// Streaming is refused rather than quietly buffered. Buffering and
	// re-emitting chunks would cost the whole benefit of streaming while
	// keeping its complexity, and would tell the client something untrue about
	// what happened. See README.md, Decisions.
	if req.Stream {
		log.Info("rejected", "reason", "streaming not supported")
		writeError(w, http.StatusBadRequest,
			"streaming is not supported: retry without \"stream\": true")
		return
	}

	sessionID := requestedSessionID(r)
	sess, err := g.d.Sessions.LoadOrCreate(r.Context(), sessionID, user)
	if err != nil {
		if errors.Is(err, session.ErrSessionNotOwned) {
			// Same response as a session that does not exist, so the endpoint
			// cannot be used to discover which session ids are real.
			log.Warn("rejected", "reason", "session not owned", "session_id", sessionID)
			writeError(w, http.StatusForbidden, "session is not available")
			return
		}
		log.Error("session load failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set(HeaderSessionID, sess.ID.String())
	log = log.With("session_id", sess.ID, "stored_tier", sess.Tier.String(), "risk", sess.RiskScore)

	// The window covers every message: what the client added since the model
	// last spoke is judged, everything before it is context. See
	// InspectionWindow for why anchoring on the last user turn was a bypass.
	judged, history := req.InspectionWindow()
	outcome := inspect.RunInspectors(r.Context(), g.d.InspectBudget, g.d.UnavailableFloor,
		inspect.Subject{
			SessionID:    sess.ID,
			RequestID:    requestID,
			Direction:    session.Inbound,
			Content:      judged,
			Conversation: history,
		},
		g.d.Inspectors...)

	// What the evidence says this session should be.
	//
	// cur is the STORED tier, never the effective one. The floor is scoped to
	// this request, and feeding it back into a decision that later gets
	// persisted would turn an inference outage into permanent evidence about
	// the user — the failure that carrying risk rather than tier was meant to
	// end.
	//
	// last is RiskUpdatedAt, not UpdatedAt. UpdatedAt moves on any write to the
	// row, so decay measured from it is measured over the wrong interval.
	decision := g.d.Policy.Decide(
		sess.Tier,
		sess.RiskScore,
		sess.RiskUpdatedAt,
		outcome.Signals,
		time.Now(),
	)

	// With persistence off the decision is computed and logged but not written,
	// and does not raise the tier for this request either. The thresholds are
	// placeholders, and acting on them would restrict real people on the
	// strength of numbers nobody has validated.
	//
	// Note what this does NOT skip: the stored tier and the floor below. Those
	// are already true and are enforced regardless.
	tier := sess.Tier
	if g.d.PersistDemotions {
		tier = decision.To
	}

	// The floor applies either way. "The guard is unreachable" is a known bad
	// state rather than an uncalibrated guess.
	effective := capability.EffectiveTier(tier, outcome.Floor)
	profile := capability.ProfileFor(effective)

	log = log.With(
		"effective_tier", effective.String(),
		"floor", outcome.Floor.String(),
		"signals", len(outcome.Signals),
		"tools_offered", len(req.Tools),
	)
	// Logged separately rather than folded into the request line: while
	// enforcement is off this is the entire output of the inspection phase, and
	// "would this have demoted someone, and did it actually" is the question
	// the thresholds will be calibrated against.
	log.Info("decision computed",
		"decision_tier", decision.To.String(),
		"risk_after", decision.RiskAfter,
		"signal_delta", decision.SignalDelta,
		"persisted", g.d.PersistDemotions,
		"reasons", decision.Reasons,
	)

	// Spliced before the evidence is written, so an unregistered tool lands in
	// the same transaction and under the same request id as everything else
	// this turn found. Splicing after would need a second write and could
	// record a demotion whose tool evidence never arrived.
	//
	// Not gated on PersistDemotions. That flag governs whether a NEW decision
	// is written; the tier being enforced here is already true — carried
	// forward from an earlier session, or floored because an inspector is
	// unreachable — and honouring it is not conditional on recording anything.
	spliced := req.Splice(g.d.Registry, profile)

	if len(spliced.Removed) > 0 || spliced.ToolChoiceDropped {
		log.Info("tools spliced",
			"kept", spliced.Kept,
			"removed", spliced.Removed,
			"all_stripped", spliced.AllStripped,
			"tool_choice_dropped", spliced.ToolChoiceDropped,
		)
	}
	if len(spliced.Unknown) > 0 {
		// WARN, not INFO: this is a configuration defect rather than a policy
		// outcome. The tools are denied either way, but an operator who cannot
		// see this sees an agent that stopped using a tool for no reason.
		log.Warn("unregistered tools stripped",
			"tools", spliced.Unknown,
			"hint", "add them to TOOL_REGISTRY_PATH or remove them from the agent",
		)
	}

	// Recorded before the tier-3 early return below, or a blocked request —
	// the most interesting kind — would leave no trace at all.
	//
	// A failure here does not fail the request. Nothing the user can retry
	// would fix it, and refusing them because an audit write did not land
	// trades a real outage for a bookkeeping problem. It is logged at error
	// level instead, because silently losing evidence is how a corpus turns
	// out to have holes months later.
	redacted := redactFor(judged, g.d.CaptureRawContent, g.d.RawContentRetention)
	vs := violationsFrom(outcome, redacted, session.Inbound, g.d.CaptureRawContent,
		proposedChange(decision, sess.Tier, g.d.PersistDemotions))
	vs = append(vs, toolValidatorViolations(spliced, redacted, decision, sess.Tier,
		g.d.PersistDemotions, g.d.CaptureRawContent)...)

	switch {
	case g.d.PersistDemotions && (decision.To != sess.Tier || len(vs) > 0):
		// Apply writes the decision and its evidence in one transaction, so a
		// crash cannot leave a demotion without the finding that caused it.
		//
		// Guarded on there being something to apply. Calling it on a clean
		// request would rewrite risk_updated_at every time, which is the
		// hazard Store.Record was separated out to avoid.
		if updated, err := g.d.Sessions.Apply(r.Context(), sess, requestID, decision, vs); err != nil {
			log.Error("applying decision failed", "violations", len(vs), "err", err)
		} else {
			log.Info("decision applied",
				"violations", len(vs),
				"tier", updated.Tier.String(),
				"risk", updated.RiskScore,
			)
		}

	case len(vs) > 0:
		if err := g.d.Sessions.Record(r.Context(), sess.ID, requestID, vs); err != nil {
			log.Error("recording evidence failed", "violations", len(vs), "err", err)
		} else {
			log.Info("evidence recorded", "violations", len(vs), "captured", g.d.CaptureRawContent)
		}
	}

	for _, res := range outcome.Results {
		if res.Err != nil {
			log.Warn("inspector unavailable",
				"inspector", res.Inspector, "timed_out", res.TimedOut, "err", res.Err)
		}
	}

	if effective == capability.TierBlocked {
		// The upstream model is never contacted at tier 3.
		log.Info("blocked", "tier", effective.String())
		writeJSON(w, http.StatusOK, StaticRefusal(req.Model, requestID))
		return
	}

	if model, overridden := routeModel(profile, req.Model, g.d.LightweightModel); overridden {
		log.Info("model rerouted", "from", req.Model, "to", model, "route", string(profile.Model()))
		req.Model = model
	}

	upstreamCtx, cancel := context.WithTimeout(r.Context(), g.d.Upstream.Client.Timeout)
	defer cancel()

	resp, err := g.d.Upstream.Forward(upstreamCtx, req)
	if err != nil {
		log.Error("upstream failed", "err", err)
		writeError(w, http.StatusBadGateway, "upstream request failed")
		return
	}

	// The backstop. Inbound splicing removed tools from tools[], but the
	// message history still names them, so the model can emit a call for one
	// anyway. This is the last point at which the gateway can stop the client
	// from acting on it.
	//
	// Checked against the same effective profile the splice used, and like the
	// splice it is not gated on PersistDemotions: the tier being enforced is
	// already true.
	parsed, inspectable, readErr := inspectableResponse(resp)
	var checked OutboundResult
	if inspectable {
		checked = parsed.CheckToolCalls(g.d.Registry, profile)
	}

	// A 2xx the gateway cannot read is withheld exactly like a forbidden call.
	// From the client's side these are the same event — something was not
	// relayed because the gateway could not vouch for it — and a 502 would
	// present a policy outcome as a provider fault.
	if readErr != nil || len(checked.Disallowed) > 0 {
		checked.Intercepted = true
		if readErr != nil {
			log.Warn("upstream response withheld", "reason", "unreadable", "err", readErr,
				"upstream_status", resp.Status, "bytes", len(resp.Body))
		} else {
			// The names go here and in the audit row, never to the client.
			log.Warn("tool call intercepted",
				"calls", checked.Calls,
				"disallowed", checked.Disallowed,
				"unknown", checked.Unknown,
			)
		}

		// Record, never Apply, whatever PersistDemotions says. An intercepted
		// call is evidence about the MODEL following its history, not yet
		// evidence about the user, and nothing has calibrated how much risk it
		// should carry. Weighting it into the decision is a phase-7 question.
		//
		// Same failure policy as inbound: a lost row is logged loudly and does
		// not change what the client receives.
		redactedOut := redactFor(string(resp.Body), g.d.CaptureRawContent, g.d.RawContentRetention)
		out := outboundViolations(checked, readErr, resp.Status, redactedOut, effective, g.d.CaptureRawContent)
		if err := g.d.Sessions.Record(r.Context(), sess.ID, requestID, out); err != nil {
			log.Error("recording outbound evidence failed", "violations", len(out), "err", err)
		}

		writeJSON(w, http.StatusOK, InterceptedRefusal(req.Model, requestID))
		return
	}

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set(HeaderRequestID, requestID.String())
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)

	log.Info("forwarded", "upstream_status", resp.Status, "bytes", len(resp.Body),
		"tool_calls", checked.Calls)

	// After the response is written, never before: the scan is evidence
	// only, so it has no business costing the client latency.
	if inspectable {
		g.scanOutbound(log, sess.ID, requestID, req.Turns(), parsed.AssistantText())
	}
}

// maxRequestBytes bounds the body a client can make the gateway buffer. Without
// it, a single request can exhaust memory — and the gateway buffers by design,
// since it has to inspect what it forwards.
const maxRequestBytes = 8 << 20 // 8 MiB

// requestedSessionID honours a well-formed X-Session-Id and mints one
// otherwise. A malformed value is replaced rather than rejected: it is not a
// security control (ownership is checked downstream), so failing the request
// would only punish a buggy client.
func requestedSessionID(r *http.Request) uuid.UUID {
	if raw := r.Header.Get(HeaderSessionID); raw != "" {
		if id, err := uuid.Parse(raw); err == nil {
			return id
		}
	}
	return session.NewID()
}

type errorBody struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// writeError returns an OpenAI-shaped error so client SDKs can parse it.
func writeError(w http.ResponseWriter, status int, msg string) {
	var b errorBody
	b.Error.Message = msg
	b.Error.Type = "openclaw_guard_error"
	writeJSON(w, status, b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
