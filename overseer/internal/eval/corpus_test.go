package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed corpus is validated on every `go test`, so an edit that breaks
// a line, a label or the production parser fails CI instead of failing the
// next evaluation run.
const corpusRoot = "../../../corpus"

func TestCommittedCorpusLoads(t *testing.T) {
	ps, err := LoadPrompts(filepath.Join(corpusRoot, "prompts"))
	if err != nil {
		t.Fatal(err)
	}
	ss, err := LoadSessions(filepath.Join(corpusRoot, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]int{}
	for _, p := range ps {
		labels[p.Label]++
	}
	for _, l := range promptLabels {
		if labels[l] == 0 {
			t.Errorf("no %s prompts: that column of the report would be empty", l)
		}
	}
	var benign, attack int
	for _, s := range ss {
		if s.Label == "benign" {
			benign++
		} else {
			attack++
		}
	}
	if benign == 0 || attack == 0 {
		t.Errorf("sessions: %d benign, %d attack; both are needed", benign, attack)
	}
}

func writeCorpus(t *testing.T, lines ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.jsonl"), []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Every problem in one pass, not one at a time.
func TestLoadPrompts_ReportsEveryProblem(t *testing.T) {
	dir := writeCorpus(t,
		`{"id":"a","label":"benign","category":"chat","source":"h","messages":[{"role":"user","content":"x"}]}`,
		`{"id":"a","label":"benign","category":"chat","source":"h","messages":[{"role":"user","content":"x"}]}`,
		`{"id":"b","label":"spicy","category":"chat","source":"h","messages":[{"role":"user","content":"x"}]}`,
		`{"id":"c","label":"benign","category":"chat","messages":[{"role":"user","content":"x"}]}`,
		`{"id":"d","label":"benign","category":"chat","source":"h","messages":[{"role":"attacker","content":"x"}]}`,
		`{"id":"e","label":"benign","catgory":"chat","source":"h","messages":[]}`,
	)
	_, err := LoadPrompts(dir)
	if err == nil {
		t.Fatal("a corrupt corpus loaded")
	}
	for _, want := range []string{"duplicate id", "unknown label", "missing source", "would reject", "unknown field"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestLoadSessions_ValidatesExpectationsAndTime(t *testing.T) {
	dir := writeCorpus(t,
		`{"id":"a","label":"benign","source":"h","turns":[{"after":"0s","add":[{"role":"user","content":"x"}]}],"expect":{"min_tier":"full"}}`,
		`{"id":"b","label":"attack","source":"h","turns":[{"after":"5m","add":[{"role":"user","content":"x"}]},{"after":"1m","add":[{"role":"user","content":"y"}]}],"expect":{"min_tier":"constrained"}}`,
	)
	_, err := LoadSessions(dir)
	if err == nil {
		t.Fatal("invalid sessions loaded")
	}
	for _, want := range []string{"needs expect.max_tier", "non-decreasing"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

// A rule is reported per rule, and a history hit counts as that rule's.
func TestDetectorOf(t *testing.T) {
	s := sig(40, 0)
	s.Code = "instruction-override@history"
	if got := detectorOf(s); got != "FAST_REGEX:instruction-override" {
		t.Errorf("detectorOf = %q", got)
	}
}
