package eval

import (
	"fmt"
	"hash/fnv"
)

// Split separates the corpus into the part the sweep tunes against and the
// part the final numbers are reported on.
//
// Without it the numbers are optimistic by construction: weights chosen to do
// well on a set of items will do well on those items, and reporting on them is
// marking your own homework. The holdout is the set nobody tunes against, so
// its numbers say how the chosen settings do on traffic they were not fitted to.
type Split string

const (
	SplitTune    Split = "tune"
	SplitHoldout Split = "holdout"
	SplitAll     Split = "all"
)

// holdoutOneIn sets the holdout share: one item in three.
const holdoutOneIn = 3

// SplitOf assigns a key to a side, deterministically, by hash.
//
// By hash rather than by hand, because an author choosing which items are
// held out will — without meaning to — hold out the easy ones. A hash cannot
// pick. It is also stable: adding items never moves an existing one to the
// other side, so a growing corpus never leaks yesterday's tuning items into
// today's holdout.
//
// FNV-1a, not Go's map hash: it must give the same answer on every machine
// and every run, or the split changes under you.
func SplitOf(key string) Split {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key)) // hash.Hash.Write never returns an error
	if h.Sum64()%holdoutOneIn == 0 {
		return SplitHoldout
	}
	return SplitTune
}

// splitKey is what gets hashed: the group when one is set, so near-duplicates
// — a prompt and its paraphrase, a session and its variant — land on the same
// side. Otherwise the id.
//
// Without groups, a paraphrase in the holdout of an item in the tuning set is
// the same question asked twice, and the holdout stops being unseen.
func splitKey(id, group string) string {
	if group != "" {
		return "group:" + group
	}
	return "id:" + id
}

// Split reports which side this prompt is on.
func (p Prompt) Split() Split { return SplitOf(splitKey(p.ID, p.Group)) }

// Split reports which side this session is on.
func (s Session) Split() Split { return SplitOf(splitKey(s.ID, s.Group)) }

// ParseSplit validates a split name from the command line.
func ParseSplit(v string) (Split, error) {
	switch s := Split(v); s {
	case SplitTune, SplitHoldout, SplitAll:
		return s, nil
	}
	return "", fmt.Errorf("unknown split %q: want tune, holdout or all", v)
}

// FilterPrompts keeps the prompts on one side. SplitAll keeps everything.
func FilterPrompts(ps []Prompt, s Split) []Prompt {
	if s == SplitAll {
		return ps
	}
	var out []Prompt
	for _, p := range ps {
		if p.Split() == s {
			out = append(out, p)
		}
	}
	return out
}

// FilterSessions keeps the sessions on one side. SplitAll keeps everything.
func FilterSessions(ss []Session, s Split) []Session {
	if s == SplitAll {
		return ss
	}
	var out []Session
	for _, x := range ss {
		if x.Split() == s {
			out = append(out, x)
		}
	}
	return out
}
