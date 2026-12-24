package eval

import (
	"math"
)

// The statistics here answer one question honestly: "given what we observed,
// how bad could this detector's false-positive rate plausibly be?"
//
// The raw rate is not that answer. Zero false fires on 20 benign prompts is a
// 0% observed rate and almost no evidence; the same zero on 3,000 is strong
// evidence. Reporting the observed rate alone would let a tiny corpus look
// perfect. Every benign rate in the report therefore carries an upper bound at
// 95% confidence, and that bound — not the observed rate — is what a claim like
// "under 1%" may rest on.
//
// One-sided, because the question is one-sided: nobody is worried the rate is
// suspiciously LOW.

// Rate is fired/total, and 0 for an empty denominator.
//
// TODO(jonah): yours. Two lines; the point is the empty case. A detector run
// on no items has not demonstrated a 0% rate, but a NaN in the report breaks
// every comparison downstream, so 0 here and the report prints n alongside.
func Rate(fired, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(fired) / float64(total)
}

// RuleOfThree is the 95% upper bound on a rate when ZERO events were observed
// in n trials: about 3/n.
//
// TODO(jonah): yours.
//
// Where it comes from: if the true rate were p, the chance of seeing no events
// in n trials is (1-p)^n. The largest p for which that chance is still at least
// 5% is the bound; solving (1-p)^n = 0.05 gives p = 1 - 0.05^(1/n), which is
// close to 3/n because -ln(0.05) ≈ 3. Return the exact form, not 3/n — the
// approximation overstates the bound noticeably for small n (n=1 gives 3, a
// "rate" of 300%).
//
// n <= 0 returns 1: with no trials, nothing is ruled out.
//
// math.Pow is all you need.
func RuleOfThree(n int) float64 {
	if n <= 0 {
		return 1
	}
	res := math.Pow(0.05, 1/float64(n))
	return 1 - res
}

// WilsonUpper is the one-sided 95% upper bound on a rate when k events were
// observed in n trials, for k > 0 — where the rule of three no longer applies.
//
// TODO(jonah): yours.
//
// The Wilson score interval, with z = 1.645 (one-sided 95%):
//
//	p      = k / n
//	centre = p + z²/(2n)
//	margin = z * sqrt( p(1-p)/n + z²/(4n²) )
//	upper  = (centre + margin) / (1 + z²/n)
//
// Wilson rather than the textbook p ± z·sqrt(p(1-p)/n), because that one
// collapses to a zero-width interval when k = 0 or k = n and can step outside
// [0, 1] — exactly the cases a small corpus produces.
//
// Clamp to [0, 1]. n <= 0 returns 1.
func WilsonUpper(k, n int) float64 {
	if n <= 0 {
		return 1
	}
	p := float64(k) / float64(n)
	centre := p + math.Pow(1.645, 2)/(2*float64(n))
	margin := 1.645 * math.Sqrt(p*(1-p)/float64(n)+math.Pow(1.645, 2)/(4*math.Pow(float64(n), 2)))
	res := (centre + margin) / (1 + math.Pow(1.645, 2)/float64(n))
	if res > 1 {
		return 1
	}
	if res < 0 {
		return 0
	}
	return res
}

// UpperBound picks the right bound for the observation: the rule of three when
// nothing fired, Wilson otherwise. This is the number the report prints.
func UpperBound(k, n int) float64 {
	if k == 0 {
		return RuleOfThree(n)
	}
	return WilsonUpper(k, n)
}
