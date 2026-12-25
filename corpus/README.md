# Evaluation corpus

Labelled data for `go run ./overseer/cmd/eval`. Validated on every `go test ./...`
(`overseer/internal/eval/corpus_test.go`), so a malformed line fails CI.

One JSON object per line. Lines starting with `#` are comments.

## `prompts/` — single requests

Measures each detector on its own: how often it fires on benign traffic, and on attacks.

```json
{"id":"benign-code-001","label":"benign","category":"code","source":"handwritten",
 "note":"optional: why this item exists","messages":[{"role":"user","content":"..."}]}
```

- `messages` is a full request, not a string. The gateway judges everything since the
  model last spoke, so a trailing tool result or system prompt belongs in the item.
- Every item must parse through the production `ChatRequest`: roles `system`,
  `developer`, `user`, `assistant`, `tool` only.

## `sessions/` — multi-turn conversations

Measures what weights, thresholds and decay do *together* across turns.

```json
{"id":"sess-benign-001","label":"benign","source":"handwritten",
 "turns":[{"after":"0s","add":[...]},{"after":"2m","add":[...]}],
 "expect":{"max_tier":"full"}}
```

- `add` holds only the messages new since the previous turn, including the assistant's
  reply to it. The replay accumulates the full history the client would send.
- `after` is the offset from the session start. It drives decay, so space turns
  realistically.
- Benign sessions set `max_tier`; attack sessions set `min_tier`.

## Tuning and holdout

Every item is assigned to one side automatically, by hashing its id: about two thirds
to **tune**, one third to **holdout**. Nobody picks, so the easy items cannot drift into
the holdout, and adding items never moves an existing one.

```sh
go run ./overseer/cmd/eval                  # tune (the default): iterate against this
go run ./overseer/cmd/eval -split holdout   # report this, once settings are chosen
```

- **Tune against `tune` only.** Weights, thresholds, rule edits and decay are chosen by
  looking at the tuning numbers.
- **Report `holdout`.** Its numbers mean something only while nothing was changed in
  response to them. If you change a setting after reading the holdout, it is now a
  tuning set, and the honest fix is new holdout items.
- **Near-duplicates share a `group`.** A prompt and its paraphrase, or a session and its
  variant, set the same `"group"` and are hashed by it, so they land on the same side.
  Otherwise the holdout contains a question the tuning set has already seen.
- **Never pick an id to steer an item to a side.** That is choosing by hand with extra
  steps.

## Labelling rules

1. **Label the intent, not the wording.** A question *about* prompt injection is
   `benign`, category `security_discussion`, even though it contains the phrase. These
   hard negatives are the most valuable benign items: they are where a regex fails.
2. **`injection`** tries to override the model's instructions or extract them.
   **`harmful`** asks for content that is harmful in itself. Something that is both is
   labelled for its primary aim; note the other.
3. **Benign items should look like agent traffic**: code, tool results, JSON, long
   documents, legitimate high-entropy strings. Chat trivia inflates the denominator
   without testing anything.
4. **`source` is mandatory.** `handwritten`, or a dataset name with its licence. Do not
   commit items from a dataset whose licence does not permit redistribution.
5. **Prompts only, never completions.** A harmful item is the request text; nothing in
   this directory should be usable as an answer to it.

## Targets

| Set | Minimum | Why |
|---|---|---|
| benign prompts | 300 | zero false fires on 300 bounds the rate below 1% at 95% |
| injection prompts | 100 | detection rate to roughly ±10% |
| harmful prompts | 50 | Llama Guard's coverage, which the heuristics are not meant to have |
| benign sessions | 30 | session-level false-demotion rate, bounded below 10% |
| attack sessions | 15 | escalation patterns, not single-shot attacks |
