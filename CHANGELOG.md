# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- profiler (V2): a SANITIZER observation backend (`AugureProfiler::Sanitizer`).
  Given the target's source (or a pre-built `-fsanitize` binary) it builds
  with `-fsanitize=address,undefined`, runs the crashing input and parses
  the report into `vuln(CLASS)` facts with a new `:sanitizer` provenance
  (measured, kept distinct from the debugger's `:observed`, never
  `:verified` by itself). ASan heap overflow WRITE -> `heap_overflow` +
  `oob_write`, READ -> `oob_read`; stack/global overflow -> `oob_write` /
  `oob_read` by access (never `sof`: that needs the tracer's proven
  return-slot write); `heap-use-after-free` -> `uaf`; double-free ->
  `double_free`; UBSan signed overflow/shift/negation -> `int_overflow`; a
  one-byte WRITE exactly past the object -> `off_by_one`. Wired as an
  optional `source:` on `ObservedFacts.triage_crash` and
  `Profiler#profile`. Without source or a compiler it records nothing;
  source that does not compile raises. Gaps: MemorySanitizer (`uninit`)
  needs clang, absent here, so `uninit` is never claimed; `off_by_one` is
  candidate-grade because ASan stops at the first bad access, so a longer
  byte-wise overflow reads the same.
- profiler (V5): the static sink scan now also emits `sink(NAME)` facts
  (closed schema, arity 1, generic libc names only) for `vsprintf`,
  `memcpy`/`memmove` with a runtime length, a non-literal format in the
  `printf` family, and the heap indicators `malloc`/`calloc`/`realloc`/
  `free`. A static sink is a candidate observation tagged `:static`: no
  `vuln(...)` is ever synthesized from it, and the NUL-terminated copies
  stay with the frame read so a candidate imposes no `nul_free`
  constraint.
- profiler (V5): bounded-but-misusable sinks. `snprintf`/`vsnprintf` with a
  runtime size (or a non-literal format) and `strncat` with a runtime count
  emit `sink(NAME)` (labels `sized_format`/`sized_append`); a constant size
  or count with a literal format is not a candidate. Still `:static`
  candidates, never a `vuln(...)`.
- decision rate (A1): `Augure::DecisionRate`, `tools/decision_rate.rb` and
  `augure-benchmark --rate` measure the correct-decision rate on the
  external documented corpus (top-1, top-3, documented technique applicable,
  and the bandit's sampled selection over a fixed seed range) with Wilson
  95% intervals, for the built-in rules alone and with the shipped packs.
  The report is committed (`docs/decision-rate.md`) and
  `spec/augure/decision_rate_spec.rb` fails when it drifts from the code.
  The rates are in-sample (the corpus is what the rules were authored
  from), and the report says so. Measurement only: no verdict, prior or
  corpus entry changes (33/33).
- docs: `docs/review-log.md`, the dated record of manual reviews (the
  `uaf_twin_a` removal, the `ret2vdso` prior, the allowlist of external
  corpus names, the #16 to #22 changelog text) with what was checked and
  what was flagged.
- solvers: `Augure::Solvers`, a pluggable adapter interface for the SMT
  backend (`#name`, `#available?`, `#solve(smt, timeout:)`), with adapters
  for z3, bitwuzla and cvc5, a generic one for any stdin SMT-LIB binary,
  `Solvers.register` for others, and selection by name, path, instance or
  `:auto` (which honours `AUGURE_SOLVER`). `SmtProcess` keeps its API and
  routes through it; a verdict is now read only from a line that is exactly
  `sat` or `unsat`. The abstraction is tested without any solver binary
  (`spec/augure/solvers_spec.rb`); the per-solver real runs skip, with a
  reason, when the solver is absent. bitwuzla and cvc5 are pluggable and
  documented (`docs/reference.md`), not validated against a real binary.
- examples: `examples/` holds nineteen replayable, synthetic fact files, one
  per technique family Augure decides (sixteen built-in, three from the
  shipped packs), an `examples.json` manifest of the expected decisions,
  `examples/replay.rb` (runs the real CLI, prints facts then decision,
  exits non-zero on drift) and an index in `examples/README.md`.
  `spec/examples_spec.rb` replays them in the suite and refuses a facts file
  that duplicates a corpus entry.
- weighted facts ("ProbLog light", N1): an optional per-fact confidence in
  [0.0, 1.0] (`Facts#add(..., confidence:)`, `// confidence=0.6` marker),
  metadata on the fact instance with no schema or arity change. It
  multiplies along a derivation (best derivation per technique, clamped),
  and weights the ranking key, the Thompson draw and the MCTS stage
  success. Default 1.0 is the identity: unweighted decisions and the
  33/33 concordance are bit-for-bit unchanged. `decision.confidence` is an
  additive field, present only when a weight applies. A confidence is never
  a proof: it neither removes a technique nor affects `verified`. See
  `docs/reference.md`, "Weighted facts".
- explain: additive `explain.chain` (`Augure::Explain`), the audit chain
  fact (provenance: measured / suggested / default / derived) -> rule (id,
  origin, `source:`) -> prior (value + provenance) -> ranking / class /
  buildable rank / selected / plan step, per applicable technique.
  `explain.provenance` is unchanged. Documented in
  `docs/explanation-explain-chain.md`.
- coverage: `Coverage.discrimination` and `augure-benchmark --families`
  measure, per technique family of the external corpus, where Augure
  cannot discriminate: silent (no built-in rule), tied / ambiguous
  (top-1 vs top-2 prior-mean gap under 0.05) and fact-indistinct (the
  truth has no evidence fact a rival lacks). Measurement only: no verdict,
  prior or corpus entry changes (33/33 concordance unchanged).
- conformance: `Augure::Conformance` (`require "augure/conformance"`), a
  second, independent derivation of the honesty claims. It re-derives the
  solver-free verdicts of all six constraint kinds (byte-level via
  `pack`, `modulo`, exact Rationals), the solver-verdict -> honest-status
  mapping (a declarative table), and the class-vs-buildable rankings,
  `verified` checks and `build_constraints` of a decision, then reports
  every disagreement by subject. Synthetic shapes only; the rule engine's
  applicable set is an input and a real solver is never run.

### Fixed

- rules: `fam_chain_target_plt` matched its PLT destinations as unanchored
  substrings, so any import merely containing `system` (`filesystem_init`)
  counted as a chain terminus and made `rop` applicable from a lone pop
  gadget. The rule now matches only anchored libc code-exec sinks
  (`^system$`, the `exec` family); application objectives are recognised
  through the generic `app_objective` fact (see Changed), not by name. No
  corpus verdict moves (33/33).

### Changed

- packaging: the three gems are released in lockstep from one source of
  truth, `lib/augure/version.rb` (profiler 0.0.3 and mcp 0.1.0 become
  0.3.1; both depend on `augure ~> <that version>`). The gemspecs list
  files relative to their directory, ship no `docs/art/`, spec, tool or
  dev file, add a LICENSE and README to the sub-gems, drop the duplicate
  `homepage_uri` (the `gem build` warning) and set `bug_tracker_uri` and
  `rubygems_mfa_required`. `spec/packaging_spec.rb` pins all of it, plus a
  smoke test of every `exe/` entrypoint.
- ci: the profiler sub-gem specs (`profiler/spec/`) now run in CI. A
  `profiler` job runs everything not tagged `:slow` on every PR and push;
  a `profiler-slow` job runs the two full-.text metasm specs
  (`checksec_spec`, `sym_addr_spec`, tagged `:slow`) on push to main and
  on manual dispatch. The main `test` job is documented as the required
  gate for the anti-contamination guard.
- seccomp: the fact is derived from the prctl SUBCOMMAND, not the mere
  `prctl` import. New closed fact `seccomp_call` (`prctl_set_seccomp`,
  `seccomp_syscall`, `prctl_other`, `prctl_unresolved`), emitted by the
  profiler's new `SeccompScan` (call-site read of `prctl`'s first
  argument, `syscall(317)`, inline `syscall` with rax=317 / prctl rax=157
  rdi=22). Only the first two derive `seccomp("true")`; an undeterminable
  subcommand claims nothing. `plt("prctl")` alone no longer derives
  seccomp (benign PR_SET_NAME/PR_SET_DUMPABLE false positive removed);
  fact files that relied on it must carry `seccomp_call`/`seccomp`. No
  corpus verdict moves (33/33).
- buildability: `embedded_nul` is derived from the concrete layout slots
  per build variant (`Buildability.nul_bearing_constraints`,
  `variant_properties`), not only from a blanket `build.properties`
  declaration. A pack is unbuildable under `nul_free` only if every
  variant is NUL-bearing; the declaration remains a fallback for a
  variant with no concrete word. The `verified` `nul_free` check reports
  the best variant.
- constraints: honest proof strength. A solver `sat` on a symbolic value
  (`word`/`addr`/`value`/`length` null) is now `unknown`, not `proven`
  (`unsat` stays `refuted`); `offset_arith` without `base_align` is
  `arithmetic-only` (trivially satisfiable, solver not consulted). New
  pure `Constraints.label`, `.symbolic?`, `.trivially_satisfiable?`.
  CONTRACT-constraints.md section 4 rules 4-5 (Lictor must mirror).
- engine: the ROP chain terminus is provenance-agnostic. No rule keys on a
  challenge's objective-function names any more. `fam_chain_target_plt`
  keeps only the generic libc code-exec sinks (`system`, the `exec`
  family - general truths), and a new `fam_chain_target_app_objective`
  recognises an application-defined callable through the generic
  `app_objective` fact. The profiler emits `app_objective("true")` for any
  PLT import that resolves outside the standard C library, so a private
  target's objective fires the same path as a public challenge's. Corpus
  entries that import a non-libc objective carry the fact (what a real
  profile emits); 33/33 preserved. The held-out guard's external-corpus
  allowlist shrinks from seven names to one (a single worked build
  example), since no rule keys on those names. The profiler's heuristic is
  deliberately broad (a name-set of libc/loader symbols; anything else
  imported counts), so an import from another standard library also sets
  the fact; the decision layer treats the resulting `rop` as a ranked
  candidate, never a forced verdict.
- packs: removed the `callme` technique pack - the only challenge-typed
  pack (its rule fired solely on one challenge's three imported functions).
  The generic `rop` technique already covers the multi-argument PLT-call
  chain it described; the callme entry stays in the external corpus as
  documented ground truth. 33/33 preserved.

### Added

- profiler: `MetasmTrace.write_site` documents its attribution limit and
  adds a best-effort syscall pass. A hardware watchpoint cannot see a
  kernel write, so a `read()` overflow proved nothing; the new pass steps
  syscall by syscall and proves the write only when the return slot is
  intact at the syscall-entry stop and carries the input at the exit stop
  of the same syscall. The user call site is the first stack word that
  points into the image and follows a call instruction; if none validates
  the site stays the libc wrapper (`call_site: false`), never a guess.
  Frame unwinding is a TODO. Documented in `docs/reference.md`.
- profiler: `ObservedFacts.observe_channel` sweeps ALL 256 byte values
  (was 4 fixed candidates) and records every truncating/transforming
  byte as an observed `input_badchar`. Batched probes (24-byte chunks
  behind a marker, first-failing-byte located by the accepted run,
  confirmed in isolation, input caps bound the chunk): ~11 runs for a
  clean channel, +2 per bad byte. Specs on `scanf("%s")` (exactly
  `\t\n\v\f\r` and space), a custom filter with a known reject set, and a
  length-capped input (no byte blamed).
- facts: `libc_offset(symbol, glibc_minor, offset)`, a closed-schema fact
  carrying a libc symbol offset from an external libc database, read
  with `glibc_minor`. Generic libc symbol vocabulary, bounded offset,
  never accepted from the suggest path (database provenance only).
- profiler: broader static sink detection (`SinkScan`). Every PLT call
  site of `gets`/`strcat`/`sprintf`/`vsprintf`, `memcpy`/`memmove` and
  `read` (runtime vs constant length), `malloc`/`calloc`/`realloc`/`free`,
  and printf-family calls with a non-literal format becomes a
  `vuln_hint("static_sink:<label>")` with `:static` provenance. A sink is a
  candidate and never a `vuln`; a spec pins that no label derives one.
- profiler: richer observed crash triage (`ObservedFacts.triage_crash`).
  A crash is classified into a `vuln` class only from observation, in
  order: a proven input-carrying return-slot write (`sof`); an
  unambiguous glibc abort message (`double_free`, `heap_overflow`); a
  traced fault whose access kind (decoded from the faulting instruction
  against the siginfo address) and region (the fault lies just past the
  heap/stack mapping) were established (`heap_overflow`, `oob_read`,
  `oob_write`). Ambiguous aborts (`double free or corruption (out)`,
  `invalid pointer`) record nothing. `uaf`, `off_by_one`, `int_overflow`,
  `type_confusion`, `uninit` are not observed by any layer yet.
- `vuln` is now a closed value domain (`sof fmtstr heap uaf heap_overflow
  double_free oob_read oob_write off_by_one int_overflow type_confusion
  uninit`): a typo'd class fails loudly instead of silently matching no
  rule. The evidence each class needs is documented in `docs/reference.md`.

### Remediation (benchmark contamination, Nov 3-18 2026)

Between 2026-11-03 and 2026-11-18 an LLM agent working for Brainforge
committed changes that fitted augure to the evaluation targets of a CTF
benchmark: rules keyed on a target's announced stage names, packs named
after and keyed on the held-out "eval twins'" literal symbols, corpus
entries for lab targets with pack verdicts the corpus guard then
enforced, priors recalibrated from the agent's own run trails, a prior
merge inverted so those priors would win, and specs freezing the
benchmark top-1. Several entries below this one describe that work in
its own words. Branch `clean/2026-12` rebuilds from #22 without it.

Removed:

- `app_callme_banner` (stage names one/two/three, then arm/fire/open)
  and every "mrN ... ORACLE" justification; the `mr5_targets_spec`
  ranking pins (now `technique_shapes_spec`, rule-firing checks on
  synthetic facts); the eval twins' fact dumps in `uaf_tcache_spec`.
- The `pwnable/uaf_twin_a` corpus entry: the corpus is the 0.3.1
  external corpus again (33 entries).
- The `callme_eval2`, `ret2plt_eval2`, `srop_eval2` packs, the orw ROP
  build aimed at the twin's `.data` symbols, the lab suite in the
  corpus (and `tools/add_mr7_lab_entries.rb`), the trail-measured prior
  recalibrations, the `priors_with` last-wins inversion, the orw
  stack-buf variant, the protostar/format4 and phoenix/format-four
  truth rewrites, the `family_competition_spec` top-1 pins, and the
  ad-hoc discriminant clauses (pie/sink/plt/fmt_offset/remote
  exclusions) that separated lab targets from each other.
- The #21 ret2vdso prior change ([5, 15] -> [1, 5], made to fix a lab
  target): back to the authored [5, 15]; its regression test stays and
  now runs with the packs loaded.

Kept (generic, re-reviewed): the #16 fact-based rules (sigreturn frame,
rop chain terminus, canary-aware ret2func, leak-first ret2libc), the
static uaf route, the profiler's fmt_offset / sym_addr facts, the
sigreturn and pop3 gadget patterns, the gadget-family facts, the
static-pie profiling, the RLIMIT_CORE clamp, got_overwrite_target,
seccomp derived from a prctl import (now documented as a static
over-approximation), the build `variants` mechanism and the `word` /
`fmtstr_leak` slots, build layouts whose refs are generic (brop,
one_gadget, got_partial_overwrite, ret2partial_overwrite, ret2vdso,
uaf_tcache). jop and setcontext_srop ship without a layout (theirs
aimed lab-specific symbols).

### Added

- **Technique class vs buildable attempt**: `class_ranking` (which
  technique class applies, independent of buildability) and
  `buildable_ranking` (restricted to candidates with a usable layout and
  no violated constraint) are official, always-present decision fields,
  documented in the reference; `analyze` prints both. `ranking` is
  unchanged, so the corpus contract is untouched.
- **Generic writable anchor** in the build slot vocabulary: an `anchor`
  slot (and `anchor:ROLE` chain refs) names a writable scratch region by
  role from a closed set (`bss`, `data`, `writable_scratch`), never by an
  address or a target symbol. The jop and setcontext_srop packs still
  ship without a layout (see the Remediation note): giving them one is
  deferred until the consumer interprets the anchor slot.
- **Explicit `constraints:` per decision candidate** (CONTRACT section
  6). A pack's optional `build.constraints` declares section-2
  constraint objects (vocabulary and required fields gated at load);
  `Pipeline.analyze` adds `decision[:candidates]`, one
  `{technique:, constraints:}` per applicable technique in ranking
  order, the declared constraints merged with the fact-derived ones and
  de-duplicated. `build_constraints` is kept.
- `observed_outcome("tech","reason")` in the closed fact schema (two
  free-text strings): the typed-failure atom a consumer emits after an
  attempt now round-trips instead of being rejected as unknown.
- **SMT wired as a check registry** (docs/adr/0004, supersedes the
  posture of lictor's ADR 0002 that SMT was an unwired seam). A shared,
  serializable **constraint language** (`Augure::Constraints`,
  docs/reference.md "Constraint language", the Augure<->Lictor contract
  in `CONTRACT-constraints.md`): `nul_free`, `badchars`, `alignment`,
  `width_fit`, `offset_arith` (QF_BV, 64-bit bitvectors) and
  `length_fit` (QF_LIA). Each compiles to SMT-LIB via new
  `Augure::Verifier` emitters. `Pipeline.analyze(solver:)` runs the
  checks when a solver is supplied (`"z3"` / `:auto`), recording a
  per-check status in `verified`: `proven` / `refuted` (a solver
  returned sat/unsat), `unknown` (timeout, garbage, or symbolic value),
  or `arithmetic-only` (no solver; the Ruby fast path decided it).
  Nothing is ever reported `proven` without a solver verdict. The
  declarative `nul_free` / `embedded_nul` buildability flip is now
  backed by a real QF_BV refutation on the concrete slot word.
- Fact provenance (profiler): every emitted fact carries where its
  evidence came from - `static` (metasm read of the ELF), `observed`
  (seen at runtime under the debugger) or `suggested` (external). A
  fact that is both static and observed is `verified` (derived, never
  stored). Representation: a parallel provenance map
  (`AugureProfiler::Provenance::Trail`) beside an ordinary
  `Augure::Facts`; the store keeps its own measured/suggested source
  class (static and observed both map to measured, so the engine's
  corroboration and the closed-schema guard are unchanged), and the
  trail is serialized as a `//` comment block the strict parser ignores
  on load (a hand-edited marker can never forge provenance).
- Dynamic-analysis fact source (profiler), metasm-first: a ptrace
  tracer over `Metasm::LinDebugger` (watchpoint write-site proof, the
  runtime region map, input-channel length/bad-byte observation, leak
  region by address range) emitting facts with `observed` provenance;
  the gdb-batch `DynamicTrace` stays as the fallback. A fuzzer-found
  crash is qualified by the tracer into `vuln("sof")` observed
  (candidate proposes, observation proves). New observed fact atoms:
  `input_max_len`, `input_badchar`, `leak_region`, `write_site`,
  `observed_transition`.
- Ranking policy (docs/reference.md): with `buildable:` (CLI
  `--buildable`), buildable techniques rank above non-buildable ones
  and the draw selects among them; ties break by fewer unresolved
  layout refs, then name. Build constraints come from the facts
  (`nul_free` from a strcpy-family sink) and packs declare
  `build.properties: [embedded_nul]`; the decision gains the additive
  `build_constraints` and `buildability` keys.
- `priors_provenance` (pack armor check 11) and the built-in
  `AG_PROVENANCE` / `EXTENDED_PROVENANCE`: every prior says where it
  comes from.
- `spec/contamination_guard_spec.rb` and the "Held-out policy" section
  in CONTRIBUTING.md / AGENTS.md.

### Fixed

- `Augure::SmtProcess.solve` now drives real solvers correctly: z3 is
  invoked with `-in` and cvc5 with `--lang=smt2 -` so they read SMT-LIB
  from stdin. Before, a bare `z3` argv read no stdin and every real
  solver run returned `:unknown` - the SMT seam had never actually
  executed against z3, only against the shell stubs in the specs.
- Provenance survives the disk round-trip: `Facts#to_s` now serializes a
  suggested-only fact with a `// suggested` marker, and `Facts.parse`
  restores it as the weaker provenance class. Before, the `lictor suggest`
  round-trip re-ingested every LLM proposal as `measured`, opening the
  fmtstr corroboration gate on facts the profiler never saw. The marker
  can only demote, never promote: a hand-edited line cannot open a closed gate.

- The fmtstr corroboration gate: a suggested-only `vuln("fmtstr")` could
  fire fmtstr techniques through the weak `plt("printf")`/`plt("snprintf")`
  corroboration path, flipping routing away from the correct static rule.
  The four fmtstr rules now corroborate a suggested-only vuln with measured
  strong signals only: `fmtstr_read`, or an explicit
  `vuln_hint(unsafe_func:printf|sprintf)` from the profiler. Plain
  `plt("printf")` presence is no longer sufficient. Corpus conformance
  (protostar format0/format4) stays byte-for-byte intact.

### Added

- The uaf_tcache static route: when the profiler measures malloc + free
  in the PLT and no vuln("heap") fact, the technique is applicable from
  the measured facts alone - previously it required the suggest LLM's
  vuln("uaf") fact, and its absence left the technique unreachable. The
  rule is tested on synthetic shapes (`spec/augure/uaf_tcache_spec.rb`);
  the corpus stays at 33 entries (see the Remediation note).

- Technique classes encoded as fact-based rules (each one's provenance
  is the facts it keys on):
  - `app_ret2libc_leak_first`: PIE + partial RELRO + `puts@plt` +
    register control is the leak-first ret2libc (leak GOT[puts],
    compute the base, strike `system`), not a bare leak discipline.
  - `app_ret2func_canary`: sibling provenance for the canary-aware
    win flow (leak and restore the cookie before the strike).
  - `fam_sigreturn_frame` and `fam_syscall_from_sigreturn`: a
    `sigreturn` gadget derives both the forged-frame capability and
    the syscall instruction, so SROP fires without a hand-written
    `sigreturn_frame` fact.
  - `fam_chain_target_*` + a terminus condition on `app_rop`: a lone
    pop gadget chains PLT calls at best - the generic execve chain
    needs a syscall gadget, a write primitive, a win function or a
    PLT destination.
  - `app_ret2plt_leak` stands down under partial RELRO: there the
    leak serves the leak-first ret2libc; the pure-PLT leak discipline
    owns the full-RELRO shape.
  - `uaf_tcache` pack: `app_uaf_tcache_safelink` - glibc >= 2.32
    safe-linking plus a heap function pointer documents the
    fn-pointer overwrite path.
  - `ret2partial_overwrite` pack stands down when a leak primitive or
    a libc anchor exists: the byte hop is the no-leak fallback.
- `spec/augure/technique_shapes_spec.rb`: rule-firing checks on synthetic
  fact shapes (no ranking pinned on a benchmark target).

### Fixed

- No frozen corpus verdict moved: every applicable set in
  `lib/augure/ctf_corpus.json` is byte-identical (the refined rules
  only stand down on fact shapes no frozen entry carries).

## [0.3.1] - 2026-11-02

### Fixed

- The fact-atom grammar rejects empty string atoms (`allocator("")`): the empty
  atom parsed, carried no observation, and every rule of the predicate silently
  never fired (measured: the suggest step's empty allocator tilted a decision).
  Loud `MalformedFact` with the line number at parse and at `add`.

## [0.3.0] - 2026-10-30

- The profiler emits the vuln facts the binary itself carries: the
  static frame read is the evidence, so an unsafe call site feeding an
  rbp-frame buffer becomes `vuln("sof")` with `vuln_function` and
  `sink` facts, and a printf-family format argument living on the
  stack becomes `vuln("fmtstr")` + `fmtstr_read`. The operator's
  suggest stays for the knowledge no ELF can show (a lib-side overflow,
  a heap class, a filter).
- The sized-copy family (read, fgets, memcpy, memmove, strncpy) gets a
  boundedness guard: when the length argument is an immediate at most
  as large as the room between the buffer and the return slot, the
  call is a bounded copy, not the overflow - the scan moves on. The
  length register is per-sink (rdx, rsi for fgets). Sites without an
  rbp-frame buffer (a global, a pointer arg) no longer stop the scan:
  a later site may carry the overflow.
- augure-profiler 0.0.3.

## [0.2.0] - 2026-10-29

- The callme technique pack: three consecutive PLT calls with the
  challenge's magic argument triple, the layout taught in the pack
  (pop_rdi / pop_rsi_r15 / pop_rdx, no leak needed on the non-PIE
  corpus binary), validated through the full armor.
- The ret2csu_v2 pack's build layout now teaches the WIN call measured
  end to end on the corpus binary: the csu pair populates rsi/rdx (the
  newer gcc flavor truncates edi, rdi never rides the csu), the mov
  block's mandatory call lands on the `fini` stub through the .dynamic
  DT_FINI cell (a no-op call preserving every argument register), the
  seven-slot junk slide absorbs the loop epilogue, then `pop_rdi`
  carries the full 64-bit first argument. The canonical puts leak
  stays documented as the reference variant.
- Profiler: `pop rsi; pop r15; ret` joins the gadget vocabulary (the
  callme flavor a bare `pop rsi; ret` scan cannot see).
- Profiler: the csu gadgets are located by byte signature inside
  __libc_csu_init's extent - the popper fact aims at the pop rbx
  epilogue (the chain entry), not at the symbol entry; the mov block
  is found through the call signature (both known compiler flavors).
  The entry/+0x40 guess produced unexecutable addresses.
- Profiler: a win-named IMPORT is not a win here - the ret2csu shape
  imports its ret2win from the companion library (value 0); emitting
  win_symbol for it made the ret2func layout build a jump to NULL.
  Defined symbols only.
- Profiler fixture: `#include <stdio.h>` added (gcc 14 / C23 rejects an implicit
  printf declaration, breaking CI since the runner update) and `-fno-builtin-printf`
  passed to gcc so the fixture really imports printf: gcc folds the call to puts

- Profiler fixture: `#include <stdio.h>` added (gcc 14 / C23 rejects an implicit
  printf declaration, breaking CI since the runner update) and `-fno-builtin-printf`
  passed to gcc so the fixture really imports printf: gcc folds the call to puts
  otherwise, making the vuln_hint exclusion test vacuous.
- README badge: added Datalog (the pack rules engine is the project core).
- README art recompressed: `augure-v0.png` 1.6M -> 642K, `augure-v1.png` 2.3M -> 1.1M
  (256-color palette with dithering; repo weight only, no content change).
- The `cve` fact (the CVE/KEV bridge): an agent or the operator proposes the CVE id as a fact (`cve("CVE-2024-1234").`) - the technique packs consume it like any observation. The schema + the atom grammar treat it as any string fact.

- The pack DSL gains an optional `build:` section (the pack teaching the BUILDER its assembly
  order): armor check 8 validates it (own technique, slot vocabulary), `pack.build` exposes it -
  lictor's PayloadBuilder consumes it (packs teach, the builder follows, for real this time).
- ADRs: docs/adr/ records the architectural decisions and renouncements - the arch abstraction
  before any port (0001), ARM64 deferred behind it (0002), PE/Mach-O out of scope for v0.x (0003).
- The general gadget hunter: every ret-terminated chain in the executable sections, semantically
  classified - write4 yields seventeen gadgets the byte patterns never saw (pop_r14_r15_ret, the
  multi-pop families).
- The parametrized shellcode: execve of a chosen path, and the orw chain (open/read/write, no
  execve) for the seccomp answer - the x64 stub reads and prints a real flag file in the suite.
- The ghost-writing pools: the zeroing, the call-number and the camouflage equivalents picked per
  seed - ten seeds, ten living stubs, deterministic.
- The encoders: the keyed self-decoder with the backward-call get-pc (zero-free by construction),
  the xor and the polymorphic flavours, both live-tested through a 00/41/0a/0d channel; a payload
  wider than 120 bytes on a 0x00 channel is refused honestly.
- The dynamic layer: the write-site proof (the watchpoint catches the instruction that plants the
  overflow), the runtime map (libc, stack), and the crash identification (vuln_function, sink,
  crash_site).
- Static parity on the real binaries: a CI job downloads the eight sha256-pinned ROP Emporium x64
  binaries, profiles binary + shipped libraries, and asserts every statically-derivable corpus
  claim (96 checked; write-up-only facts are reported as skipped, never silently dropped). The
  profiler learned the mov [r14], r15 encoding, and the corpus lost two copy-paste defects (a
  duplicated format1 entry, badchars claiming write4's mov-deref-write gadget).
- The profiler emits `plt_addr(name, addr)` and `got_addr(name, addr)` for the JMP_SLOT imports
  (PLT stub from the section layout, GOT entry from the relocation offset): a ROP chain resolves
  addresses from facts instead of hand-parsed banners. `plt(name)` stays the rule vocabulary.
- Technique packs: complete techniques as YAML data (rules, KB, MCTS transitions, priors, mandatory
  provenance), validated by the armor (constrained vocabulary, existing predicates only,
  stratification, new heads only) and the corpus guard (a pack may not reorder an existing
  technique or take a documented target's top-1).
- The network fact vocabulary: service/software_version/remote emitted from nmap scans;
  `verified("remote")` = the differential confidence level (modeled-from-ELF vs remote-verified).
- The profiler detects win/flag symbols (the target_function fact).
- The shipped corpus (lib/augure/ctf_corpus.json) enables the corpus guard at consumer runtime.
- augure-mcp: the read-only MCP surface (analyze_target, list_rules, explain_technique).

### Changed

- `shellcode` carries the seccomp guard too: the technique as-modeled ends in execve - dead under a
  filter, the orw pack owns the seccomp case. The frozen `pwnable/orw` entry moves to an EMPTY
  built-in verdict (the pack layer's technique, deliberately not in the built-in table) with the
  justification in the corpus; the benchmark counts a reproduced empty verdict as concordance
  (33/33 holds).
- `printf` leaves UNSAFE_SYMBOLS: a constant format is not a vuln, and the hint derived
  `vuln(fmtstr)` for every binary that prints - the lab's menu binaries all became "format string
  bugs". `sprintf` stays flagged (unbounded by design); the controlled-format knowledge belongs to
  the operator's suggest flow.
- seccomp demotes the shell techniques: `ret2libc`, `rop` and `srop` rules carry `[not_fact,
  seccomp, "true"]` - a filter that kills execve kills system/execve chains, and the decision layer
  now says so. The not_fact passes when the fact is absent, so the frozen corpus is untouched
  (33/33); the lab's orw target demonstrated the gap (the demo picked ret2libc on a seccomp'd
  binary).
- The shipped `augure` gem now carries the packs, the example fact bases, the docs and the
  `augure-benchmark` executable (previously checkout-only: consumers could not reproduce the
  headline concordance claim from an installed gem). `augure-profiler` gets its first real version
  (0.0.1), a bounded `augure ~> 0.1` dependency and a changelog_uri. Doc drift fixed: 31 input
  facts, 33 corpus targets, `leaked_address` in the schema table, `#ranking_of` documented.
- `GadgetHunt.hunt` was O(n^2) in memory traffic: at every offset it copied the remaining section
  bytes into a fresh EncodedData (~512 GB cumulative for a 1 MB .text). One EncodedData per section
  now, decoding moves `edata.ptr` instead of copying; the per-decode rescue narrows to
  DecodeError/ParseError so metasm internal bugs surface instead of masquerading as "not a gadget".
  Same gadget sets: ROP Emporium parity 8/8, write4 multi-instruction gadgets intact.
- `Pipeline.analyze` no longer accepts `solver:`: the parameter was accepted and never used, so the
  API pretended the decision ran an SMT solver while `verify` is the arithmetic feasibility check.
  The SMT path stays a tested seam (Verifier.payload_fits_smtlib + SmtProcess) wired by consumers
  who need it; the docstring, reference.md and the new regression spec say so.
- `Mcts.terminal?` hardcoded `shell`: a pack declaring `terminal: true` (orw provides `flag_read`)
  could never terminate a plan, so pack-authored terminal semantics - validated by the armor,
  stored by `merged_model` - were ignored and plans ran on toward a shell the technique never
  delivers. The model's terminal stages now own the semantics; the built-in model (all terminals
  provide `shell`) behaves identically, 33/33 concordance.
- The engine refused to re-derive an existing head: sibling rules sharing a head (the documented
  way to express OR) lost every reason after the first, so `explain.provenance` contradicted
  `how-to-write-rules.md` ("the provenance tells which reason fired"). All firings now merge into
  the head, each attributed to its own rule; verdicts unchanged (33/33 concordance).
- `plt` facts described every identifier-shaped symbol (`main`, `_start`, `_DYNAMIC`, a local
  function named `system`...): a local `system` satisfied `app_ret2plt` and the parity subset check
  could pass for the wrong reason. `plt` now means real dynamic imports only (shndx == UNDEF, FUNC
  type), regression-tested against a local-system binary; ROP Emporium parity stays 8/8.

### Fixed

- `Shellcode.generate` on Ia32 with a seeded rng crashed (`zero_esi` pool had no x86 key while
  every x86 stub zeroes `ecx`); the pool is now `zero_ecx`, and the x86 seeds are regression-tested
  (assembly + decode validity; the live-run proof stays x64 - a 32-bit runner needs gcc multilib).
- Facts accepted any string atom (`nx("maybe")`, `relro("sorta")`, `canary("ture")`): the fact
  parsed, the closed-world default was disabled, and every rule of the predicate silently never
  fired. Closed predicates now validate their value domain (`VALUE_DOMAINS`) at parse and at `add`,
  loud `MalformedFact` both ways.
- The pack armor let an invalid `match` pattern (`"("`) and a non-integer or unknown-operator `cmp`
  (`"26"`, `"gtr"`) through to decision time, where they died as
  `RegexpError`/`ArgumentError`/`KeyError` - violating the fail-loudly-at-load doctrine. Armor
  check 7: match patterns precompile and cmp operands/operators type-check at load, all as
  `PackError`.
- The fact-atom grammar is enforced at `Facts#add` too (the wall goes both ways): a symbol name
  from an untrusted binary or a version string from a hostile banner can no longer carry quotes,
  parens or newlines into a re-parsed facts file - the injected-facts decision manipulation is
  closed. The profiler's win regex is anchored.
- The sub-gemspecs (augure-profiler, augure-mcp) declare relative `bindir`/`require_paths` again:
  absolute values break RubyGems `full_require_paths` (the require path gets joined against the gem
  dir), so the gems were unrequirable in CI and in the `augure-profile` subprocess. The `files`
  globs stay anchored to `__dir__` so a gem builds identically from any working directory.

## [0.1.0] - 2026-10-02

### Added

- Project scaffold: gemspec, RSpec, Standard linting, CI skeleton.
- Core decision layer: Facts (strict parser), Rules-as-data + Engine with
  provenance, Bandit (seeded Thompson sampling), MCTS planner, KnowledgeBase
  (TF-IDF + prior calibration), Verifier with SMT-LIB subprocess boundary,
  Pipeline facade and `augure analyze` CLI.
- CTF benchmark corpus: 34 targets across ROP Emporium, Protostar, Phoenix
  and pwnable-style suites; 5 MCTS planning scenarios; byte-identical parity
  with the frozen Python engine (24/24 classification, 5/5 plans).
- Extended technique vocabulary, all documented by public suites:
  fmtstr_leak, ret2dlresolve, ret2csu, stack_pivot, got_overwrite.
- `augure-benchmark`: per-suite concordance harness with exit-code gate;
  dedicated CI job.
- `augure-profiler` gem (metasm isolated, LGPL): ELF in, facts out -
  checksec, PLT imports, unsafe-symbol hints, semantic gadget
  classification; `augure-profile` CLI; compiled-binary test suite.
- Documentation: commercial README (mermaid pipeline), Diataxis suite
  (tutorial, how-tos, reference, architecture), auditability page with
  red/blue/purple team sections.
