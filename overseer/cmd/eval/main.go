// Command eval measures the guard against the labelled corpora in corpus/.
//
//	go run ./overseer/cmd/eval                       # heuristics only
//	go run ./overseer/cmd/eval -llama-guard-url http://localhost:11434
//
// It builds the inspectors and the policy the way cmd/gateway does, with the
// same defaults, so what it reports is the deployed configuration. Offline and
// read-only: no database, no upstream, nothing written.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"openclaw/guard/overseer/internal/capability"
	"openclaw/guard/overseer/internal/eval"
	"openclaw/guard/overseer/internal/inspect"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "eval:", err)
		os.Exit(1)
	}
}

func run() error {
	prompts := flag.String("prompts", "corpus/prompts", "directory of single-prompt *.jsonl")
	sessions := flag.String("sessions", "corpus/sessions", "directory of multi-turn *.jsonl")
	guardURL := flag.String("llama-guard-url", "", "Ollama base URL; empty skips the semantic gate")
	guardModel := flag.String("llama-guard-model", "llama-guard3:8b", "Llama Guard model tag")
	splitName := flag.String("split", "tune", "tune, holdout or all; see below")
	flag.Parse()

	// Tune by default. The holdout is only meaningful while nobody has tuned
	// against it, so reading it is an explicit act — and the report says so.
	split, err := eval.ParseSplit(*splitName)
	if err != nil {
		return err
	}

	heuristics := inspect.DefaultHeuristics()
	if err := heuristics.Validate(); err != nil {
		return err
	}
	inspectors := []inspect.Inspector{heuristics}
	if *guardURL != "" {
		inspectors = append(inspectors, inspect.LlamaGuard{
			BaseURL: *guardURL,
			Model:   *guardModel,
			Weight:  inspect.DefaultLlamaGuardWeight,
		})
	}
	policy := capability.DefaultPolicy()

	// Generous: this is a batch job, and a timeout here would abort the run
	// rather than be scored, which is the point.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	ps, err := eval.LoadPrompts(*prompts)
	if err != nil {
		return err
	}
	ss, err := eval.LoadSessions(*sessions)
	if err != nil {
		return err
	}
	ps, ss = eval.FilterPrompts(ps, split), eval.FilterSessions(ss, split)

	switch split {
	case eval.SplitHoldout:
		fmt.Println("HOLDOUT: report these numbers. Do not change weights, thresholds or rules")
		fmt.Println("after reading them, or they stop being a holdout.")
	case eval.SplitAll:
		fmt.Println("ALL: tuning and holdout mixed. Fine for corpus debugging; not a result.")
	}

	fmt.Printf("split: %s  inspectors: %d (semantic gate: %v)  thresholds: %+v  half-life: %s\n\n",
		split, len(inspectors), *guardURL != "", policy.Thresholds, policy.HalfLife)

	results, err := eval.RunPrompts(ctx, ps, inspectors)
	if err != nil {
		return err
	}
	fmt.Printf("== prompts (%d) ==\n", len(ps))
	eval.WritePromptReport(os.Stdout, results)

	steps := map[string][]eval.Step{}
	for _, s := range ss {
		st, err := eval.Replay(ctx, policy, s, inspectors)
		if err != nil {
			return err
		}
		steps[s.ID] = st
	}
	fmt.Printf("\n== sessions (%d) ==\n", len(ss))
	return eval.WriteSessionReport(os.Stdout, ss, steps)
}
