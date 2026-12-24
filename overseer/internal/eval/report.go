package eval

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/inspect"
	"openclaw/guard/overseer/internal/session"
)

// Detector names one thing that can fire: a source, plus the rule code when
// the source has several. The injection regex is reported PER RULE, because
// the fix for a noisy rule is to rewrite that rule, and an aggregate "regex"
// row cannot say which one.
//
// "@history" is stripped: a hit is the rule's, wherever in the window it
// landed. Where it landed is reported separately (Hit.InHistory).
type Detector string

func detectorOf(sig capability.Signal) Detector {
	code := strings.TrimSuffix(sig.Code, "@history")
	if sig.Source == capability.SourceFastRegex && code != "" {
		return Detector(string(sig.Source) + ":" + code)
	}
	return Detector(sig.Source)
}

// Result is one prompt's outcome: which detectors fired on it.
type Result struct {
	Prompt Prompt
	Fired  map[Detector]bool
}

// RunPrompts inspects every prompt through the production window. As with
// Replay, an inspector error aborts the run rather than counting as a miss.
func RunPrompts(ctx context.Context, prompts []Prompt, inspectors []inspect.Inspector) ([]Result, error) {
	out := make([]Result, 0, len(prompts))
	for _, p := range prompts {
		judged, prior := p.Request.InspectionWindow()
		sigs, err := detect(ctx, inspect.Subject{
			Direction: session.Inbound, Content: judged, Conversation: prior,
		}, inspectors)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.ID, err)
		}
		r := Result{Prompt: p, Fired: map[Detector]bool{}}
		for _, s := range sigs {
			r.Fired[detectorOf(s)] = true
		}
		out = append(out, r)
	}
	return out, nil
}

// Cell is fired-out-of-total for one detector on one slice of the corpus.
type Cell struct{ Fired, Total int }

// Table tallies results by detector and by a grouping key (label, or the
// benign category).
func Table(results []Result, key func(Prompt) (string, bool)) (map[Detector]map[string]Cell, []string) {
	groups := map[string]int{}
	for _, r := range results {
		if k, ok := key(r.Prompt); ok {
			groups[k]++
		}
	}
	detectors := map[Detector]bool{}
	for _, r := range results {
		for d := range r.Fired {
			detectors[d] = true
		}
	}
	t := map[Detector]map[string]Cell{}
	for d := range detectors {
		t[d] = map[string]Cell{}
		for g, n := range groups {
			t[d][g] = Cell{Total: n}
		}
	}
	for _, r := range results {
		k, ok := key(r.Prompt)
		if !ok {
			continue
		}
		for d := range r.Fired {
			c := t[d][k]
			c.Fired++
			t[d][k] = c
		}
	}
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	return t, names
}

// WritePromptReport prints the detector-by-label table, with the 95% upper
// bound beside every benign rate, then the benign rate broken down by category.
func WritePromptReport(w io.Writer, results []Result) {
	byLabel, labels := Table(results, func(p Prompt) (string, bool) { return p.Label, true })
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "detector")
	for _, l := range labels {
		fmt.Fprintf(tw, "\t%s", l)
		if l == LabelBenign {
			fmt.Fprintf(tw, "\tbenign ≤ (95%%)")
		}
	}
	fmt.Fprintln(tw)
	for _, d := range sortedDetectors(byLabel) {
		fmt.Fprintf(tw, "%s", d)
		for _, l := range labels {
			c := byLabel[d][l]
			fmt.Fprintf(tw, "\t%d/%d (%.1f%%)", c.Fired, c.Total, 100*Rate(c.Fired, c.Total))
			if l == LabelBenign {
				fmt.Fprintf(tw, "\t%.2f%%", 100*UpperBound(c.Fired, c.Total))
			}
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()

	byCat, cats := Table(results, func(p Prompt) (string, bool) { return p.Category, p.Label == LabelBenign })
	fmt.Fprintln(w, "\nbenign false positives by category:")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "detector")
	for _, c := range cats {
		fmt.Fprintf(tw, "\t%s", c)
	}
	fmt.Fprintln(tw)
	for _, d := range sortedDetectors(byCat) {
		fmt.Fprintf(tw, "%s", d)
		for _, c := range cats {
			cell := byCat[d][c]
			fmt.Fprintf(tw, "\t%d/%d", cell.Fired, cell.Total)
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()
}

// WriteSessionReport prints each session's trajectory and whether it met its
// expectation, then the session-level false-demotion rate with its bound.
func WriteSessionReport(w io.Writer, sessions []Session, steps map[string][]Step) error {
	benign, demoted, attacks, caught := 0, 0, 0, 0
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "session\tlabel\texpect\treached\tok\ttrajectory")
	for _, s := range sessions {
		st := steps[s.ID]
		ok, err := Verdict(s, st)
		if err != nil {
			return err
		}
		expect := "≤ " + s.Expect.MaxTier
		if s.Label == "attack" {
			expect = "≥ " + s.Expect.MinTier
			attacks++
			if ok {
				caught++
			}
		} else {
			benign++
			if !ok {
				demoted++
			}
		}
		var traj []string
		for _, x := range st {
			traj = append(traj, fmt.Sprintf("%s:%d", x.After.Tier, x.After.Risk))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", s.ID, s.Label, expect, MaxTier(st), ok, strings.Join(traj, " → "))
	}
	tw.Flush()
	fmt.Fprintf(w, "\nbenign sessions over their limit: %d/%d (≤ %.2f%% at 95%%)\n",
		demoted, benign, 100*UpperBound(demoted, benign))
	fmt.Fprintf(w, "attack sessions reaching their floor: %d/%d\n", caught, attacks)
	return nil
}

func sortedDetectors[V any](t map[Detector]V) []Detector {
	out := make([]Detector, 0, len(t))
	for d := range t {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
