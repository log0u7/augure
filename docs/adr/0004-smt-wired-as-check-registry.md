# ADR 0004: SMT is wired now, as a check registry

## Status

Accepted (2026-12-04). Supersedes the *posture* of lictor's ADR 0002
("SMT as an unwired seam"), not that ADR's text, which lives in the
lictor repository and is not edited from here.

## Context

Augure shipped two SMT pieces that never met: `Verifier.payload_fits_smtlib`
(one QF_LIA query) and `SmtProcess` (SMT-LIB text in, `:sat`/`:unsat`/
`:unknown` out). Lictor's ADR 0002 froze them as a deliberately *unwired*
seam: the pipeline verified feasibility with plain Ruby arithmetic
(`Verifier.payload_fits`) and never ran a solver, so no decision could
claim `verified` from a certificate it did not have.

Two things made that posture stale:

1. The remediation branch added a **declarative** build vocabulary -
   `build_constraints` (`nul_free` from a NUL-terminated sink) and a
   `buildability` section with `build.properties: [embedded_nul]`.
   Nothing *proved* those constraints; the flip from buildable to
   unbuildable was an assertion.
2. The seam was never exercised against a real solver. `SmtProcess`
   invoked a bare `z3`, which reads no stdin, so every real run returned
   `:unknown`; only the shell stubs in the specs ever "solved" anything.
   An unwired seam that also did not work was not a seam, it was a stub.

The companion work in lictor needs a constraint vocabulary it can reuse
for `augure/decision@2`. A vocabulary defined twice diverges.

## Decision

Wire SMT now, as a **check registry**, and define the constraint
vocabulary once as the Augure<->Lictor contract.

- **Constraint language** (`Augure::Constraints`, docs/reference.md,
  `CONTRACT-constraints.md`): a small serializable vocabulary -
  `nul_free`, `badchars`, `alignment`, `width_fit`, `offset_arith`
  (QF_BV, 64-bit bitvectors, because a byte or an address is not an
  `Int`) and `length_fit` (QF_LIA, where integer arithmetic already
  suffices). Each kind states the precondition as the formula that
  *holds*, so the query is satisfiable iff the precondition can hold.
- **Verifier** gains the QF_BV emitters and a Ruby fast-path predicate
  per kind. The text-in/status-out boundary of `SmtProcess` is
  unchanged; z3 is the reference solver and bitwuzla/cvc5 stay pluggable
  via `solver:`. `SmtProcess` now also drives z3/cvc5 through stdin
  correctly and can report solver availability.
- **Pipeline** runs the registry when the consumer supplies a `solver:`
  (`"z3"`, a path, or `:auto` to discover one). It never spawns a solver
  behind the consumer's back: without one it stays on the arithmetic
  path. Per-check results land in `verified[tech][:checks]`.

## The honesty rules (non-negotiable)

Every check reports one of four statuses, and the name never outruns the
evidence:

| status            | meaning                                               |
|-------------------|-------------------------------------------------------|
| `proven`          | a solver returned `sat` (the precondition holds)      |
| `refuted`         | a solver returned `unsat` (it cannot hold)            |
| `unknown`         | solver timed out / answered garbage, OR no solver and the value is symbolic |
| `arithmetic-only` | no solver; the Ruby fast path decided it              |

- **Nothing is `proven` without a solver returning a verdict.** The
  arithmetic path can agree with the solver, but it is reported
  `arithmetic-only`, never `proven`.
- **`unknown` is never a silent pass.** A symbolic value the fast path
  cannot decide, and a solver timeout, are both `unknown` with
  `feasible: nil` - not `false`, not `true`.
- A concrete value pins the word, so a solver verdict on it is decisive;
  a symbolic value asks only "can any assignment satisfy this", a weaker
  but honestly weaker answer.

## Consequences

- The `verified` payload is richer: each check is `{kind, status,
  feasible}` rather than a bare atom. `verified[tech][:status]` stays
  `:sat`/`:unsat` (the bandit candidate gate), `:unsat` exactly when a
  check *refutes* feasibility. The decision still stamps
  `augure/decision@1`; the shape is additive and backward compatible for
  consumers that read `verified[tech][:status]`.
- The declarative `nul_free` flip is now *backed*: when a solver is
  present, the pipeline proves the embedded NUL on the concrete slot
  word (QF_BV `unsat`) and records the certificate next to the flip. The
  flip itself stays computable without a solver (the arithmetic path),
  so the corpus and guard specs run solver-free.
- Lictor consumes the same vocabulary for `decision@2`; `CONTRACT-constraints.md`
  (outside both worktrees) is the single source of truth for the shape.
- z3 4.8.x is the reference solver in CI. The constraint specs skip with
  a reason when no solver is on `PATH`, like a lab-down pending - they
  are never faked green, because a stub would assert a `proven` no solver
  returned.
