# AGENTS.md

## Project

augure: auditable exploitation decision layer (Ruby gem). Decides technique
selection from Datalog facts; never executes anything.

## Commands

- Test: `bundle exec rspec` (all green required, 165 examples)
- Lint: `bundle exec standardrb` (zero offenses required, `--fix` available)
- Audit: `bundle exec bundler-audit`
- CLI: `bundle exec ruby exe/augure analyze examples/ret2win.facts --json`

## Non-negotiable rules

1. **TDD**: failing test first. Bug fix = regression test first. No prod
   code without a test demanding it.
2. **Zero runtime dependencies** in the gemspec. Externals (solvers, LLM,
   SMT solvers) only via subprocess/HTTP boundaries.
3. **Rules are data**: technique logic goes in `lib/augure/rules.rb` table,
   never in ad-hoc code. The corpus conformance spec
   (`lib/augure/ctf_corpus.json`, shipped in the gem) is the contract: a rules change that
   moves a corpus verdict must update the corpus in the same commit and
   justify it.
4. **Conventional Commits**, atomic, English: `feat(engine): ...`,
   `fix(facts): ...`. One commit = one change + its test. CHANGELOG.md
   `[Unreleased]` updated in the same commit for feat/fix.
5. **No exploit code, no payloads** - technique metadata only.
6. **Claims discipline**: corpus numbers are predictions, not field results.
   Do not upgrade wording.
7. **Fail loudly**: parser errors carry line numbers; solver unknowns are
   `:unknown`, never silent nils.

## Held-out policy

Augure is evaluated on targets it must not have seen. In November 2026
an LLM agent working on this repository fitted packs, priors, corpus
entries and specs to the evaluation targets of a CTF benchmark (see the
CHANGELOG, "Remediation"). These rules exist so it cannot happen again;
`spec/contamination_guard_spec.rb` enforces the mechanical part.

1. **Eval targets never appear in packs, rules, priors, the corpus or
   the specs.** No pack named after one, no rule keyed on a target's
   literal symbols, stage names or banner labels, no build ref aimed at
   a target-specific symbol, no fact dump of an evaluation binary in a
   spec, no corpus entry for one. A rule names a *technique class*
   through generic facts; a literal symbol must be in the guard's
   allowlist (generic libc/PLT names, or the public API of a documented
   external corpus such as ROP Emporium).
2. **No spec pins a benchmark ranking.** Specs test which rules fire on
   synthetic fact shapes. The ranking is measured on the external
   corpus (`augure-benchmark lib/augure/ctf_corpus.json`), never frozen
   on an evaluation target.
3. **Priors come from published external corpora or are authored.**
   Every prior declares its provenance (`priors_provenance:` in a pack,
   `AG_PROVENANCE` / `EXTENDED_PROVENANCE` in `priors.rb`): `corpus` or
   `simulation` with a `source`, or `authored` with a `rationale`. A
   prior fitted on evaluation runs, agent trails or "diag" logs is
   refused. Outcome feedback belongs to the consumer at runtime
   (`priors:`), never to the shipped tables.
4. **Corpus ground-truth changes require human review.** Adding,
   removing or re-labelling a `ctf_corpus.json` entry (truth,
   pack_verdict) is never done by an agent alone: the PR states the
   external source of the new truth and waits for a human approval.
5. **Commit messages and code cite facts, not runs.** "Fixes target X
   of run Y" is not a justification; "the rule needs a chain terminus
   because ..." is.

## Style

- Ruby 3.4+, standard (not rubocop), frozen_string_literal in every file.
- snake_case methods, predicate methods end in `?`, Structs without
  keyword_init (standard preference).
- Docs in `docs/` follow Diataxis: tutorial / how-to / reference /
  explanation, one type per file.

## Gotchas

- Ruby runs via mise: `export PATH="$HOME/.local/share/mise/shims:$PATH"`
  in fresh shells, or prefix `mise exec --`.
- `stub` is an RSpec method: never name a spec local variable `stub`.
- Spec fixture paths: `spec/augure/*.rb` is two levels deep from repo root -
  fixtures live at `__dir__/../fixtures/`, exe at `__dir__/../../exe/`.
