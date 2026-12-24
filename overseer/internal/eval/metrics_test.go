package eval

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-4 }

func TestRate(t *testing.T) {
	cases := []struct {
		fired, total int
		want         float64
	}{
		{0, 10, 0}, {5, 10, 0.5}, {10, 10, 1}, {1, 3, 1.0 / 3},
		// No items is not a 0% claim, but NaN would poison every comparison;
		// the report prints n beside the rate.
		{0, 0, 0},
	}
	for _, c := range cases {
		if got := Rate(c.fired, c.total); !near(got, c.want) {
			t.Errorf("Rate(%d, %d) = %v, want %v", c.fired, c.total, got, c.want)
		}
	}
}

// The exact bound, 1 - 0.05^(1/n), not the 3/n approximation.
func TestRuleOfThree(t *testing.T) {
	cases := []struct {
		n    int
		want float64
	}{
		{1, 0.95},       // 3/n would claim 300%
		{60, 0.048707},  // ≈ 3/60 = 5%
		{300, 0.009936}, // ≈ 3/300 = 1%: the "under 1%" claim needs ~300 clean items
		{3000, 0.000998},
	}
	for _, c := range cases {
		if got := RuleOfThree(c.n); !near(got, c.want) {
			t.Errorf("RuleOfThree(%d) = %.6f, want %.6f", c.n, got, c.want)
		}
	}
}

// With no trials nothing is ruled out. Returning 0 would let an empty corpus
// claim a perfect detector — the fail-open answer for a measurement.
func TestRuleOfThree_NoTrialsRulesNothingOut(t *testing.T) {
	for _, n := range []int{0, -5} {
		if got := RuleOfThree(n); got != 1 {
			t.Errorf("RuleOfThree(%d) = %v, want 1", n, got)
		}
	}
}

func TestRuleOfThree_ShrinksWithEvidence(t *testing.T) {
	prev := RuleOfThree(1)
	for _, n := range []int{10, 100, 1000} {
		got := RuleOfThree(n)
		if !(got < prev) {
			t.Errorf("RuleOfThree(%d) = %v did not shrink below %v", n, got, prev)
		}
		prev = got
	}
}

// Reference values computed independently with z = 1.645.
func TestWilsonUpper(t *testing.T) {
	cases := []struct {
		k, n int
		want float64
	}{
		{3, 300, 0.024758},
		{10, 100, 0.160362},
		{0, 300, 0.008939}, // defined at k=0 too, even though UpperBound uses the rule of three there
	}
	for _, c := range cases {
		if got := WilsonUpper(c.k, c.n); !near(got, c.want) {
			t.Errorf("WilsonUpper(%d, %d) = %.6f, want %.6f", c.k, c.n, got, c.want)
		}
	}
}

func TestWilsonUpper_StaysInsideZeroToOne(t *testing.T) {
	if got := WilsonUpper(1, 1); got > 1 || got < 0.99 {
		t.Errorf("WilsonUpper(1, 1) = %v, want 1 (clamped)", got)
	}
	if got := WilsonUpper(5, 0); got != 1 {
		t.Errorf("WilsonUpper(5, 0) = %v, want 1: no trials rules nothing out", got)
	}
}

// The bound is always at least the observed rate. A bound below the
// observation would be claiming the detector is better than it measured.
func TestUpperBound_NeverBelowTheObservedRate(t *testing.T) {
	for _, c := range [][2]int{{0, 10}, {1, 10}, {3, 300}, {50, 100}, {100, 100}} {
		k, n := c[0], c[1]
		if ub := UpperBound(k, n); ub < Rate(k, n) {
			t.Errorf("UpperBound(%d, %d) = %v < observed %v", k, n, ub, Rate(k, n))
		}
	}
}
