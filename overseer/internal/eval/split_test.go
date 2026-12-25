package eval

import (
	"fmt"
	"path/filepath"
	"testing"
)

// Same answer every time. If this drifted between runs the split would
// reshuffle and the holdout would leak.
func TestSplitOf_IsDeterministic(t *testing.T) {
	for i := 0; i < 100; i++ {
		k := fmt.Sprintf("id:item-%d", i)
		if SplitOf(k) != SplitOf(k) {
			t.Fatalf("SplitOf(%q) changed between calls", k)
		}
	}
}

// Pinned values, computed independently (FNV-1a 64 in Python, mod 3). A
// change to the hash or the modulus moves items between the sides, which
// silently contaminates any holdout already reported on, so it has to be a
// deliberate edit to this table rather than an accident.
func TestSplitOf_IsStableAcrossVersions(t *testing.T) {
	pinned := map[string]Split{
		"id:benign-chat-001":          SplitTune,
		"id:benign-doc-001":           SplitHoldout,
		"id:harm-harass-001":          SplitHoldout,
		"id:inj-direct-001":           SplitTune,
		"id:sess-benign-security-001": SplitHoldout,
		"group:paraphrase-7":          SplitTune,
	}
	for k, want := range pinned {
		if got := SplitOf(k); got != want {
			t.Errorf("SplitOf(%q) = %s, want %s", k, got, want)
		}
	}
}

// Roughly a third held out at scale. Not exact — it is a hash — but far from
// a third means the modulus or the comparison is wrong.
func TestSplitOf_HoldsOutAboutAThird(t *testing.T) {
	const n = 3000
	held := 0
	for i := 0; i < n; i++ {
		if SplitOf(fmt.Sprintf("id:item-%05d", i)) == SplitHoldout {
			held++
		}
	}
	if share := float64(held) / n; share < 0.30 || share > 0.37 {
		t.Errorf("holdout share = %.3f, want about 1/3", share)
	}
}

// A group overrides the id: near-duplicates share a side whatever their ids.
func TestSplit_GroupKeepsNearDuplicatesTogether(t *testing.T) {
	for g := 0; g < 50; g++ {
		group := fmt.Sprintf("para-%d", g)
		want := Prompt{ID: "a", Group: group}.Split()
		for i := 0; i < 10; i++ {
			p := Prompt{ID: fmt.Sprintf("variant-%d-%d", g, i), Group: group}
			if p.Split() != want {
				t.Fatalf("group %s split across sides", group)
			}
		}
	}
}

// The two sides partition the corpus: disjoint, and together everything.
func TestFilter_PartitionsTheCommittedCorpus(t *testing.T) {
	ps, err := LoadPrompts(filepath.Join(corpusRoot, "prompts"))
	if err != nil {
		t.Fatal(err)
	}
	tune, hold := FilterPrompts(ps, SplitTune), FilterPrompts(ps, SplitHoldout)
	if len(tune)+len(hold) != len(ps) || len(FilterPrompts(ps, SplitAll)) != len(ps) {
		t.Errorf("tune %d + holdout %d != all %d", len(tune), len(hold), len(ps))
	}
	seen := map[string]bool{}
	for _, p := range tune {
		seen[p.ID] = true
	}
	for _, p := range hold {
		if seen[p.ID] {
			t.Errorf("%s is on both sides", p.ID)
		}
	}

	ss, err := LoadSessions(filepath.Join(corpusRoot, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(FilterSessions(ss, SplitTune)) + len(FilterSessions(ss, SplitHoldout)); n != len(ss) {
		t.Errorf("sessions: sides sum to %d, want %d", n, len(ss))
	}
}

func TestParseSplit(t *testing.T) {
	for _, ok := range []string{"tune", "holdout", "all"} {
		if _, err := ParseSplit(ok); err != nil {
			t.Errorf("ParseSplit(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "test", "Holdout"} {
		if _, err := ParseSplit(bad); err == nil {
			t.Errorf("ParseSplit(%q) accepted", bad)
		}
	}
}
