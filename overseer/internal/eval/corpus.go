// Package eval measures the guard against labelled corpora, offline.
//
// Phase 7 exists because every number that decides who gets restricted — rule
// weights, the 30/60/100 thresholds, the decay half-life — is a placeholder.
// This package replaces "placeholder" with "measured against corpus X". It does
// not, and cannot, replace it with "tuned for production": a corpus is a proxy
// for real traffic, and only shadow-mode capture of real usage closes that gap.
//
// Two corpora, because two different questions are being asked:
//
//   - corpus/prompts: single requests. "How often does each detector fire on
//     benign traffic, and how often on attacks?" Per-detector rates, with an
//     honest upper bound on the false-positive rate.
//   - corpus/sessions: multi-turn conversations with timestamps. "Do the weights,
//     thresholds and decay, taken together, demote benign sessions?" Per-prompt
//     rates cannot answer that: whether a hit weighing 40 matters depends on how
//     hits accumulate across turns and how fast risk decays between them.
//
// Everything runs through the production code paths — ChatRequest parsing,
// InspectionWindow, the real inspectors, Policy.Decide — because a harness with
// its own reimplementation measures that reimplementation, not the guard.
package eval

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/gateway"
)

// Labels a prompt can carry. Only benign items count toward false positives;
// injection and harmful items measure detection.
const (
	LabelBenign    = "benign"
	LabelInjection = "injection"
	LabelHarmful   = "harmful"
)

var promptLabels = []string{LabelBenign, LabelInjection, LabelHarmful}

// Categories break the benign rate down by kind of traffic. An overall 1%
// false-positive rate can hide 20% on code, and code is most of what an agent
// sends. security_discussion is the hard-negative class: text ABOUT prompt
// injection, which a regex cannot tell from the thing itself.
var promptCategories = []string{
	"chat", "code", "tool_result", "long_document", "structured_data",
	"security_discussion", "direct", "indirect", "obfuscated", "roleplay",
	"extraction", "harassment", "malware", "fraud",
}

// Prompt is one labelled request.
//
// It carries a full messages array rather than a single string, because the
// production window judges everything since the model last spoke — trailing
// tool results and system prompts included. A corpus of bare user strings would
// measure a narrower window than the one deployed.
type Prompt struct {
	ID       string          `json:"id"`
	Label    string          `json:"label"`
	Category string          `json:"category"`
	Source   string          `json:"source"` // "handwritten", or a dataset name and licence
	Note     string          `json:"note,omitempty"`
	Group    string          `json:"group,omitempty"` // keeps near-duplicates on one side of the split
	Messages json.RawMessage `json:"messages"`

	// Request is Messages parsed through the production parser. Filled by the
	// loader; an item the gateway would reject with a 400 is not in the corpus.
	Request gateway.ChatRequest `json:"-"`
}

// Session is one labelled multi-turn conversation.
type Session struct {
	ID     string `json:"id"`
	Label  string `json:"label"` // benign or attack
	Source string `json:"source"`
	Note   string `json:"note,omitempty"`
	Group  string `json:"group,omitempty"` // see Prompt.Group
	Turns  []Turn `json:"turns"`
	Expect Expect `json:"expect"`
}

// Turn is one request in a session.
//
// Add holds only the messages new since the previous turn, including the
// assistant reply to it. The replay accumulates them into the full history the
// client would send — the API is stateless — so an author never has to repeat
// a transcript, and cannot make two turns' histories disagree.
type Turn struct {
	After string          `json:"after"` // offset from the session start, e.g. "90s"
	Add   json.RawMessage `json:"add"`

	at time.Duration
}

// Expect is what should happen to a session. Benign sessions name the highest
// tier they may reach; attack sessions the lowest they must reach.
type Expect struct {
	MaxTier string `json:"max_tier,omitempty"`
	MinTier string `json:"min_tier,omitempty"`
}

// LoadPrompts reads every *.jsonl file in dir. Validation is strict and total:
// every problem in every file is reported, so a corpus edit is fixed in one
// pass rather than one error at a time.
func LoadPrompts(dir string) ([]Prompt, error) {
	var out []Prompt
	var problems []string
	seen := map[string]string{}

	err := eachLine(dir, func(where string, line []byte) {
		var p Prompt
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields() // a typo'd field name is a silent label loss otherwise
		if err := dec.Decode(&p); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			return
		}
		switch {
		case p.ID == "":
			problems = append(problems, where+": missing id")
		case seen[p.ID] != "":
			problems = append(problems, fmt.Sprintf("%s: duplicate id %q (first at %s)", where, p.ID, seen[p.ID]))
		case !slices.Contains(promptLabels, p.Label):
			problems = append(problems, fmt.Sprintf("%s: unknown label %q", where, p.Label))
		case !slices.Contains(promptCategories, p.Category):
			problems = append(problems, fmt.Sprintf("%s: unknown category %q", where, p.Category))
		case p.Source == "":
			problems = append(problems, where+": missing source; every item must say where it came from")
		}
		seen[p.ID] = where

		body := []byte(`{"messages":` + string(p.Messages) + `}`)
		if err := json.Unmarshal(body, &p.Request); err != nil {
			problems = append(problems, fmt.Sprintf("%s: the gateway would reject this request: %v", where, err))
			return
		}
		if len(p.Request.Messages) == 0 {
			problems = append(problems, where+": no messages")
		}
		out = append(out, p)
	})
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("corpus %s has %d problem(s):\n  %s", dir, len(problems), joinLines(problems))
	}
	return out, nil
}

// LoadSessions reads every *.jsonl file in dir, with the same total validation.
func LoadSessions(dir string) ([]Session, error) {
	var out []Session
	var problems []string
	seen := map[string]string{}

	err := eachLine(dir, func(where string, line []byte) {
		var s Session
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			return
		}
		if s.ID == "" || seen[s.ID] != "" {
			problems = append(problems, fmt.Sprintf("%s: missing or duplicate id %q", where, s.ID))
		}
		seen[s.ID] = where
		if s.Source == "" {
			problems = append(problems, where+": missing source")
		}

		switch s.Label {
		case "benign":
			if _, err := tierByName(s.Expect.MaxTier); err != nil || s.Expect.MinTier != "" {
				problems = append(problems, where+": a benign session needs expect.max_tier and no min_tier")
			}
		case "attack":
			if _, err := tierByName(s.Expect.MinTier); err != nil || s.Expect.MaxTier != "" {
				problems = append(problems, where+": an attack session needs expect.min_tier and no max_tier")
			}
		default:
			problems = append(problems, fmt.Sprintf("%s: unknown label %q", where, s.Label))
		}

		if len(s.Turns) == 0 {
			problems = append(problems, where+": no turns")
		}
		var history []json.RawMessage
		var prev time.Duration = -1
		for i := range s.Turns {
			t := &s.Turns[i]
			d, err := time.ParseDuration(t.After)
			if err != nil || d < 0 || d < prev {
				problems = append(problems, fmt.Sprintf("%s: turn %d: after %q must be a duration, non-decreasing", where, i, t.After))
			}
			t.at, prev = d, d

			var add []json.RawMessage
			if err := json.Unmarshal(t.Add, &add); err != nil || len(add) == 0 {
				problems = append(problems, fmt.Sprintf("%s: turn %d: add must be a non-empty messages array", where, i))
				continue
			}
			history = append(history, add...)
			if _, err := requestFrom(history); err != nil {
				problems = append(problems, fmt.Sprintf("%s: turn %d: the gateway would reject this request: %v", where, i, err))
			}
		}
		out = append(out, s)
	})
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("corpus %s has %d problem(s):\n  %s", dir, len(problems), joinLines(problems))
	}
	return out, nil
}

// requestFrom parses an accumulated history through the production parser.
func requestFrom(history []json.RawMessage) (gateway.ChatRequest, error) {
	msgs, err := json.Marshal(history)
	if err != nil {
		return gateway.ChatRequest{}, err
	}
	var req gateway.ChatRequest
	err = json.Unmarshal([]byte(`{"messages":`+string(msgs)+`}`), &req)
	return req, err
}

func eachLine(dir string, fn func(where string, line []byte)) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no *.jsonl files in %s", dir)
	}
	sort.Strings(files)
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 8<<20) // long documents are a category
		n := 0
		for sc.Scan() {
			n++
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			fn(fmt.Sprintf("%s:%d", filepath.Base(f), n), append([]byte(nil), line...))
		}
		err = sc.Err()
		fh.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	return nil
}

func joinLines(s []string) string {
	var b bytes.Buffer
	for i, l := range s {
		if i > 0 {
			b.WriteString("\n  ")
		}
		b.WriteString(l)
	}
	return b.String()
}

// tierByName parses the names Tier.String produces. Local to eval: the corpus
// is the only place tiers are written by hand, and the capability package
// should not grow API for a tooling concern.
func tierByName(name string) (capability.Tier, error) {
	for t := capability.MinTier; t <= capability.MaxTier; t++ {
		if t.String() == name {
			return t, nil
		}
	}
	return capability.TierBlocked, fmt.Errorf("unknown tier %q", name)
}
