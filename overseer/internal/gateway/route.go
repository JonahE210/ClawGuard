package gateway

import "openclaw/guard/overseer/internal/capability"

// routeModel decides which upstream model serves this request, and reports
// whether the client's choice was overridden.
//
// The client's model is forwarded unchanged at tiers 0 and 1, and replaced only
// at tier 2. Tier 1 is deliberately left alone: its restriction is the tool
// strip, and swapping the model as well would change the answers a legitimate
// user gets for a reason they cannot see, on the strength of thresholds nobody
// has calibrated yet.
//
// Switched on Profile.Model() rather than on the tier directly, because the
// route is the profile's decision to make. A new tier added to profile.go gets
// routed by whichever ModelRoute it declares, with nothing to update here.
//
// RouteStaticRefusal is unreachable in practice — the handler returns the
// pre-compiled refusal before it ever asks about a model — but it must not fall
// through to the client's model if that early return is ever moved, so it is
// matched explicitly.
func routeModel(p capability.Profile, clientModel, lightweight string) (string, bool) {
	switch p.Model() {
	case capability.RouteLightweightGuard, capability.RouteStaticRefusal:
		return lightweight, clientModel != lightweight
	default:
		return clientModel, false
	}
}
