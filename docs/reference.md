# Reference: fact format, rules table, API

Version: augure 0.1.x.

## Fact format

One fact per line: `predicate("string-atom").` or `predicate("atom", 42).`
Blank lines and `// comments` ignored. Rules (`:-`) rejected. Unknown
predicate, wrong arity or wrong argument type raises an explicit error with
the line number. So does:

- a **value outside a closed domain** (18 predicates are validated: the
  booleans take `"true"`/`"false"` only, `relro` takes `none`/`partial`/`full`,
  `verified` takes `"remote"` - a typo'd atom parses under a string-only
  schema, disables the closed-world default and silently kills every rule
  of the predicate; the validation makes it loud instead);
- an **atom carrying quotes, backslashes, parens or newlines** (the
  grammar keeps the fact stream a stream).

Free-form predicates (`vuln_hint`, `allocator`, `gadget`,
`win_symbol`, `plt`...) take any atom.

### A complete example

This is the shape of a `target.facts` file (see the
[tutorial](tutorial.md) for the full walkthrough):

```
// the target
nx("true").
pie("false").
canary("false").
relro("partial").

// what it imports
plt("system").
plt("puts").

// what gadgets exist inside it
gadget("pop_rdi_ret", 4198400).
gadget("ret_align", 4198404).

// what the profiler noticed
vuln_hint("unsafe_func:gets").
```

### The vuln taxonomy

`vuln` is a closed domain (a typo is a `MalformedFact`, not a silent
no-match). A `vuln(...)` fact is a CLAIM about a class; what justifies
it depends on provenance. The profiler records a class as `:observed`
only when the dynamic tracer or the C runtime actually showed it; a
static sink alone is a `vuln_hint` / `sink`, never a `vuln`.

| Class | Evidence that justifies it |
|---|---|
| `sof` | stack overflow: a watchpoint on the saved return slot fired with the input's bytes (observed), or the static frame read reached it |
| `fmtstr` | the printf-family format argument is the attacker's stack buffer (static frame read, corroborated by `fmtstr_read`) |
| `heap` | coarse heap-corruption family, supplied by the operator (`heap` predates the finer classes below) |
| `uaf` | use-after-free, supplied by the operator; no tracer observation yet |
| `heap_overflow` | observed: glibc aborted on corrupted heap metadata (`malloc(): corrupted ...`, `free(): invalid next size`, `corrupted size vs. prev_size`), or a write fault landed in the heap region |
| `double_free` | observed: glibc aborted with a `double free` message |
| `oob_read` | observed: a read-access fault whose address lies at the edge of the stack or heap mapping (not an attacker-supplied pointer) |
| `oob_write` | observed: a write-access fault whose address lies at the edge of the stack mapping (not a proven return-slot write: that is `sof`) |
| `off_by_one` | reserved: needs a one-byte boundary observation |
| `int_overflow` | reserved: needs an observed wrap of a size computation |
| `type_confusion` | reserved: operator-supplied |
| `uninit` | reserved: operator-supplied |

Reserved classes are accepted by the schema so an operator can state them;
no profiler layer emits them yet.

#### Static sink candidates

The profiler's static layer also emits `vuln_hint("static_sink:<label>")`
(provenance `:static`, weaker than an observation) for every call site
that reaches a dangerous libc function through the PLT, classified by the
argument setup it decodes (x86-64 only). A sink is a candidate, never a
`vuln`: only the dynamic crash triage corroborates one. Labels carry no
libc function name on purpose (the engine matches hints by regex).

| Label | Call sites |
|---|---|
| `unbounded_copy` | `gets`, `strcat`, `sprintf`, `vsprintf`: no length bound |
| `sized_copy` | `memcpy`, `memmove` whose length is not an immediate |
| `sized_copy_const` | the same with a constant length (weaker) |
| `fd_read` | `read` whose count is not an immediate |
| `fd_read_const` | `read` with a constant count (weaker) |
| `heap_alloc` / `heap_free` | `malloc`/`calloc`/`realloc` and `free`: heap presence |
| `format_nonliteral` | a printf-family call whose format argument is not a literal |

### Schema

| Predicate | Arity | Arg types | Meaning |
|---|---|---|---|
| `nx` | 1 | string | data execution prevention (`"true"`/`"false"`) |
| `win_symbol` | 2 | string, integer | the winning function's name and address (emitted by the profiler) |
| `crash_site` | 1 | string | the crash's identification: `ret` when the control is confirmed by the planted pattern |
| `leaked_address` | 2 | string, integer | an address the service's own banner leaked (name + value, emitted by lictor's harvest) |
| `plt_addr` | 2 | string, integer | a JMP_SLOT import's PLT stub address (name + value, emitted by the profiler from the section layout) |
| `got_addr` | 2 | string, integer | a JMP_SLOT import's GOT entry address (the relocation offset) |
| `sym_addr` | 2 | string, integer | a DEFINED symbol's absolute address (non-PIE dynamic module only) |
| `vuln_function` | 1 | string | the vulnerable function the static frame read named |
| `sink` | 1 | string | the unsafe sink (strcpy, gets, ...) the static read identified |
| `pie` | 1 | string | position-independent executable |
| `canary` | 1 | string | stack canary present |
| `relro` | 1 | string | `"none"`, `"partial"`, `"full"` |
| `plt` | 1 | string | imported function name |
| `gadget` | 2 | string, integer | gadget semantic type + address |
| `vuln_hint` | 1 | string | profiler hint, e.g. `"unsafe_func:gets"` |
| `vuln` | 1 | string | vuln class, a closed domain: see [The vuln taxonomy](#the-vuln-taxonomy) |
| `target_function` | 1 | string | win-style function present |
| `libc_present` | 1 | string | libc known/version pinned |
| `allocator` | 1 | string | `tcache`, `ptmalloc2`, `dlmalloc` |
| `glibc_minor` | 1 | integer | glibc minor version |
| `libc_offset` | 3 | string, integer, integer | a libc symbol's offset in the libc image of one glibc minor: `libc_offset("system", 36, OFFSET)`; see [libc_offset](#libc_offset) |
| `return_addr_filtered` | 1 | string | return addresses constrained (stack6-style) |
| `got_overwrite_target` | 1 | string | GOT overwrite viable |
| `function_pointer_on_heap` | 1 | string | heap function pointer |
| `seccomp` | 1 | string | seccomp filter context |
| `seccomp_call` | 1 | string | the seccomp control call a static scan read: `prctl_set_seccomp`, `seccomp_syscall` (both derive `seccomp("true")`), `prctl_other` (a benign prctl subcommand), `prctl_unresolved` (subcommand not statically determinable; claims nothing) |
| `shellcode_input` | 1 | string | input reachable and executable |
| `sigreturn_frame` | 1 | string | sigreturn frame constructible |
| `fmtstr_read` | 1 | string | format string has a read primitive |
| `fmt_offset` | 1 | integer as string | the format buffer's argument index, derived statically off the frame |
| `reloc_writable` | 1 | string | relocations writable (ret2dlresolve) |
| `dt_lazy` | 1 | string | lazy binding in effect |
| `limited_stack` | 1 | string | stack space constrains the chain |
| `service` | 1 | string | remote service name (nmap: `ssh`, `http`...) |
| `software_version` | 1 | string | remote product + version (from the scan) |
| `remote` | 1 | string | the facts describe a remote service, not a local ELF |
| `verified` | 1 | string | `"remote"` = validated by a differential probe: the remote faults like the local model |

### Weighted facts (optional confidence)

A fact instance may carry an optional **confidence** in `[0.0, 1.0]`
("ProbLog light"). It is metadata on the instance, never a predicate or an
arity change: the closed schema is untouched, and a fact without a weight
serializes and parses exactly as before.

```
plt("system"). // confidence=0.6
plt("system"). // suggested // confidence=0.6   (suggested AND weighted)
```

- Default is `1.0`, the multiplicative identity: an unweighted fact base
  produces a bit-for-bit identical decision, and `confidence` is absent from
  it. A value outside `[0, 1]` (or not a number) is a loud `MalformedFact`.
- Along one derivation confidences **multiply** (independence assumed); when
  several rules fire the same technique the **best** derivation stands (no
  noisy-or: sibling rules over shared facts are not independent). Negated
  conditions and closed-world defaults weigh 1.0. Results are clamped to
  `[0, 1]`.
- It then weights the evidence downstream: the ranking key is
  `prior_mean * confidence` (`Bandit#weighted_mean`), the Thompson draw is
  scaled the same way, and `Mcts.plan(confidence:)` scales each stage's
  success. The decision gains an additive `confidence: {technique => c}`
  (only techniques below 1.0, only when present).
- **Honesty:** a weight is a confidence, never a proof. A low-confidence fact
  does not become "proven", does not remove an applicable technique, and does
  not touch `verified` or the solver verdicts; it only lowers how the
  technique ranks. On re-adding or merging the same fact the more confident
  reading is kept.
- API: `Facts#add(name, *args, confidence: 1.0)`, `#confidence_of`,
  `#weighted?`, `Engine::Result#confidence(technique)`.

### write_site and input_badchar (observed facts)

`write_site(label)` records which kind of code wrote over the saved return
slot; `label` is generic (`libc`, `image`, `other`), never a symbol. The
profiler proves it two ways and says which:

| writer | how it is observed | label | limit |
|---|---|---|---|
| the program's own inlined code (a byte loop, an inline `rep movs`) | hardware write watchpoint on the return slot fires; pc is in the image | `image` | - |
| a libc routine (`strcpy`, `memcpy`, ...) | same watchpoint; pc is libc code | `libc` | the label names the WRITER, not the program call site that invoked it (one frame up; not unwound) |
| the kernel on the program's behalf (`read()`, `recv()`, ...) | a user-mode watchpoint never fires for a kernel write. A second pass steps syscall by syscall: the slot is intact at the syscall-entry stop and carries the input at the exit stop of the SAME syscall | `image` when the call site validates; otherwise `libc` | best effort: the call site is the first word on the stack within 8 words of `$rsp` that points into the image and is directly preceded by a call instruction (`e8`, `ff 15`, `ff d0..d7`). A wrapper frame that pushes registers (multithreaded cancellation path) can push the return address out of that window: the label then falls back to `libc` (the wrapper), never to a guessed call site. Frame unwinding through unwind tables is not implemented (TODO) |

Anything the passes cannot prove records nothing: no `write_site`, and no
`vuln("sof")` for it.

`input_badchar(byte)` is emitted for EVERY byte value (0-255) that
truncates or transforms the input path, found by running the sink: the
accepted run names the first byte that did not land, a solo run confirms
it (a length cap is not blamed on a byte), and the sweep resumes after it.
About 11 debugger runs for a clean channel, 2 more per bad byte; a byte
that cannot be measured (the sink never returns, the marker itself does
not land) is not reported.

### libc_offset

`libc_offset(symbol, glibc_minor, offset)` carries one row of an
external libc database: the offset of `symbol` from the libc base for the
libc build of that glibc minor. A `ret2libc` consumer (Lictor) reads it
together with `glibc_minor(N)`: select the rows whose second argument
equals the fact's `N`, then compute `libc_base = leaked_address - offset`
and `target = libc_base + offset(other symbol)`. The base itself comes
from the run's leak, never from this fact (in-module PIE anchoring stays
fact-driven elsewhere and is not duplicated here).

Provenance rules, enforced by the parser:

- offsets come from a documented external libc database (a distro libc
  build indexed by glibc minor), never from an evaluation target;
- a `// suggested` fact or the suggest merge path is REFUSED for this
  predicate (an LLM cannot supply a database value);
- `symbol` is a closed generic libc vocabulary
  (`Facts::LIBC_OFFSET_SYMBOLS`); `offset` is in `0...2**28`.

Specs use synthetic example offsets only. No offset is ever fitted to a
held-out target.

Defaults (closed world): absent `nx` = `"true"`, absent `pie` = `"true"`,
absent `canary` = `"false"`.

## Rules table (applicability)

| Rule ID | Head | Fires when |
|---|---|---|
| `app_shellcode` | `shellcode` | sof, NX off, no canary, return not filtered, NOT seccomp |
| `app_ret2func` | `ret2func` | sof, PIE off, target function present |
| `app_ret2plt` | `ret2plt` | sof, NX on, PIE off, `system` imported |
| `app_ret2libc_plt` | `ret2libc` | sof, `__libc_start_main` imported, NOT seccomp |
| `app_ret2libc_leak_first` | `ret2libc` | sof, NX on, PIE on, partial RELRO, `puts`, reg control, NOT seccomp |
| `app_ret2libc_libc` | `ret2libc` | sof, libc present, NOT seccomp |
| `app_rop` | `rop` | sof, NX on, gadget supply, chain terminus (syscall gadget, write primitive, win or PLT destination), NOT seccomp |
| `app_srop` | `srop` | sof, sigreturn frame, syscall gadget, NOT seccomp |
| `app_ret2plt_leak` | `ret2plt_leak` | sof, NX on, PIE on, `puts`, reg control, NOT partial RELRO (the libc hop owns that shape) |
| `app_fmtstr_write` | `fmtstr_write` | format-string vuln (NX-independent) |
| `app_fmtstr_leak_read` | `fmtstr_leak` | fmtstr + read primitive |
| `app_fmtstr_leak_pie` | `fmtstr_leak` | fmtstr + PIE on |
| `app_fmtstr_leak_canary` | `fmtstr_leak` | fmtstr + canary on |
| `app_ret2func_canary` | `ret2func` | sibling of `app_ret2func`: canary on - the flow leaks and restores the cookie |
| `app_ret2dlresolve` | `ret2dlresolve` | sof, NX on, PIE off, lazy binding, writable reloc |
| `app_ret2csu` | `ret2csu` | sof, NX on, csu gadget family |
| `app_stack_pivot` | `stack_pivot` | sof, NX on, limited stack, pivot gadget |
| `app_got_overwrite_sof` | `got_overwrite` | sof, NX on, GOT target, not full RELRO |
| `app_got_overwrite_fmtstr` | `got_overwrite` | fmtstr, GOT target, not full RELRO |
| `app_heap_tcache_alloc` | `heap_tcache` | heap, allocator tcache |
| `app_heap_tcache_glibc` | `heap_tcache` | heap, glibc 2.26..2.33 |
| `app_heap_fastbin_glibc` | `heap_fastbin` | heap, glibc < 2.26 |
| `app_heap_fastbin_alloc` | `heap_fastbin` | heap, allocator ptmalloc2 |
| `app_heap_overwrite_dlmalloc` | `heap_overwrite` | heap, dlmalloc |
| `app_heap_overwrite_fp` | `heap_overwrite` | heap, function pointer on heap |

("NOT seccomp" = the rule carries `[not_fact, seccomp, "true"]`: the
technique ends in execve, dead under any filter that kills execve; the
condition passes when the fact is absent.)

Derived relations: `vuln` (from hints), `has_reg_control`,
`has_write_primitive`, `has_syscall_gadget`, `has_csu_gadget`,
`has_pivot_gadget`, `enough_gadgets`, `sigreturn_frame` and
`has_syscall_gadget` also derive from a `sigreturn` gadget (the pivot
carries the syscall), `has_chain_target` (the rop terminus: syscall
gadget, write primitive, win function or PLT destination), `seccomp` (derived from a `seccomp_call` the profiler read:
`prctl(PR_SET_SECCOMP)` or the `seccomp(2)` syscall; a bare `prctl`
import no longer derives it, see `fam_seccomp_filter`).

## CLI

```
augure analyze <facts-file | -> [--json] [--seed N] [--packs DIR] [--buildable a,b]
augure coverage [--flip NAME:VALUE ...] [--facts FILE] [--json]
augure rules [--mitre] [--packs DIR] [--json]
augure explain <technique>
augure doctor
```

| Flag | Effect |
|---|---|
| `--json`, `-j` | machine-readable decision (analyze) / the coverage scorecard (coverage) / the Navigator layer (rules --mitre) |
| `--seed N`, `-s N` | deterministic bandit/MCTS draws |
| `--packs DIR` | merge technique packs (analyze, explain, rules --mitre's source) |
| `--buildable a,b` | analyze: the techniques the consumer can build (its built-in layouts); turns on the buildable-first ranking |
| `--flip NAME:VALUE` | coverage: a hardening override (`nx:true`, `canary:true`, `relro:full`; `NAME:nil` removes) |
| `--facts FILE` | coverage: one entry instead of the whole corpus |
| (stdin) | `-` reads facts from stdin |

Exit codes: `0` decision emitted, non-zero on malformed facts (message on
stderr names the line). `coverage` always exits 0 (an analysis, not a gate).

## Ruby API

### `Augure::Facts`

- `.parse(text) -> Facts` - strict parse, raises `MalformedFact` /
  `UnknownPredicate` with line numbers.
- `.from_file(path) -> Facts`
- `.new` + `#add(name, *args)` - the builder API (the profiler's
  contract; the same domain + grammar validation as `parse`).
- `#rel(name) -> Array<[arg, ...]> | nil` - tuples by relation.
- `#each`, `#size`, `#[]` - iteration, count, direct lookup.
- `#merge(other) -> Facts` - combined copy.
- `#to_s -> String` - deterministic emission; round-trips.
- `#add(name, *args, confidence: 1.0)`, `#confidence_of(name, *args)`,
  `#weighted?` - optional per-fact confidence (see "Weighted facts").

### `Augure::Engine`

- `.new(facts, rules: Rules.all)`
- `#run -> Result`
- `Result#applicable -> [String]` - rule-table order.
- `Result#derived(rel) -> [tuple]`
- `Result#provenance(technique) -> [{rule:, origin:, evidence:}]` - every sibling firing, each attributed

### `Augure::Bandit`

- `.new(priors: {"tech" => [alpha, beta]}, rng: Random.new)`
- `#arm(tech) -> Arm` (auto-arms unknown with (1, 1))
- `#select(verified) -> String | nil` - Thompson sample argmax.
- `#feedback(tech, success)` - updates posterior, logs history.
- `#ranking_of(techniques) -> [[tech, mean], ...]` - prior-mean pairs,
  deterministic (the method the corpus freezes; the pipeline maps
  `&:first` over it).
- `#rankings -> [[tech, mean], ...]` - ALL arms sorted by prior mean
  (deterministic, not a draw).
- `#mean(tech) -> Float` - the prior mean (alpha / (alpha + beta)).
- `#weighted_mean(tech, confidence = 1.0)` - prior mean times confidence;
  identical to `#mean` at 1.0. `#select(verified, confidence: {})` scales
  each draw the same way.
- `#select(verified)` - the Thompson sampler (the draw).

### `Augure::Mcts`

- `.plan(allowed, iterations: 2000, seed:) -> [first_move, path]`
  (`confidence: {tech => weight}` scales stage success, 1.0 = unchanged;
  `model:` overrides the transition graph; technique packs merge into
  it via `merged_model(packs)`)
- `.available(caps, allowed)`, `.transition(caps, tech)`,
  `.terminal?(caps, model:)` - terminal = any capability provided by a
  `terminal: true` stage of the model (packs own their semantics; the
  built-in model's terminals all provide `shell`).
- `.stage(tech)` - one stage's `[requires, provides, terminal, success]`.
- `STAGE_MODEL` - the technique transition graph.

### `Augure::Pack` / `PackLoader`

- `Pack.load_file(path)` - validates a technique pack (YAML) through
  the **10 armor checks** (see [pack-format.md](pack-format.md)): shape,
  stratification, new heads, provenance, kb/mcts/priors shapes, match
  regexes + cmp types (7), the optional `build:` (8), `detection:` (9),
  `mitre:` (10).
- `PackLoader.load_dir(dir) -> [Pack]`, `.priors_with(packs, base)`,
  `.mcts_model(packs)`.
- `.corpus_guard(packs)` - refuses any pack that reorders an existing
  technique or takes a documented target's top-1; honors a documented
  `pack_verdict` entry (the pack answer must ARRIVE) and tolerates
  empty frozen verdicts.
- The gem SHIPS all 20 packs (`packs/` in the gem); `packs/ret2csu_v2.yml`
  is the canonical authoring example.

### Constraint language

*The Augure<->Lictor contract.* A small, serializable vocabulary of
numerical and byte preconditions a pack or a decision can declare and
that compiles to SMT-LIB. Augure emits and checks these; lictor's
`augure/decision@2` reuses the EXACT same shape, so a precondition
travels from the decision layer to the builder without translation. The
authoritative spec (for the lictor side) is `CONTRACT-constraints.md` at
the repo-set root; this section is its reference copy.

A constraint is a plain object keyed by `kind`. Byte/address kinds use
**QF_BV** (64-bit bitvectors, because a byte or a 64-bit address is not
an `Int`); the pure size kind stays **QF_LIA**. Every kind states the
precondition as the formula that *holds*, so the query is satisfiable
iff the precondition can hold.

| kind | JSON shape | QF | holds iff |
|---|---|---|---|
| `nul_free` | `{kind, slot?, word: int\|null, width: 1..8 = 8}` | BV | no `0x00` byte in the low `width` bytes of `word` |
| `badchars` | `{kind, slot?, bytes: [int], word: int\|null, width: 1..8 = 8}` | BV | none of `bytes` appears in the low `width` bytes of `word` |
| `alignment` | `{kind, addr: int\|null, modulus: int}` | BV | `addr % modulus == 0` |
| `width_fit` | `{kind, value: int\|null, bytes: 1..8}` | BV | `value` fits in `bytes` bytes (a partial overwrite) |
| `offset_arith` | `{kind, target: int, k: int = 0, base_align: int\|null}` | BV | `target == base + k` for a symbolic leaked `base` (optionally `base % base_align == 0`) |
| `length_fit` | `{kind, length: int\|null, buffer: int}` | LIA | `length <= buffer` |

A `null` value is **symbolic** (unknown, e.g. a leaked base, an
unprofiled slot); a concrete value pins the word, so a solver verdict on
it is decisive. The registry returns `{kind, status, feasible}`:

| `status` | `feasible` | meaning |
|---|---|---|
| `proven` | `true` | a solver returned `sat` (the precondition holds) |
| `refuted` | `false` | a solver returned `unsat` (it cannot hold) |
| `unknown` | `nil` | solver timed out / answered garbage, OR no solver and the value is symbolic |
| `arithmetic-only` | `true`/`false` | no solver; the Ruby fast path decided it |

**Proof strength follows value concreteness.** A solver `sat` is
`proven` only when the value the constraint is about is concrete; on a
symbolic (`null`) value `sat` maps to `unknown` (some assignment works,
which says nothing about the value a build will carry), while `unsat`
stays `refuted` (no assignment works). `offset_arith` without
`base_align` is trivially satisfiable: it is `arithmetic-only` true and
never reaches the solver; give `base_align` for a decisive answer.
`Constraints.label(c, verdict)` is the pure verdict-to-status mapping,
`Constraints.symbolic?(c)` and `.trivially_satisfiable?(c)` expose the
two predicates.

**Nothing is `proven` without a solver verdict** (ADR 0004). The
arithmetic path can agree with a solver, but it is reported
`arithmetic-only`, never `proven`; `unknown` is never a silent pass.

- `Augure::Constraints.normalize(hash) -> frozen string-keyed Hash` (raises on an unknown kind or missing field)
- `Augure::Constraints.to_smt(c) -> String` (SMT-LIB v2 text)
- `Augure::Constraints.arithmetic(c) -> true | false | nil` (fast path; nil = symbolic)
- `Augure::Constraints.check(c, solver: nil, timeout: 10) -> {kind:, status:, feasible:}`

### `Augure::Verifier`

- `.payload_fits(buffer_size:, payload_min:) -> :sat | :unsat`
- `.bad_bytes?(payload:, bad_bytes:) -> bool`
- `.rop_chain_feasible?(...) -> bool`
- arithmetic fast path per kind: `.nul_free?`, `.badchars_ok?`, `.aligned?`, `.width_fits?`, `.offset_feasible?`, `.length_fits?` (`nil` when a value is symbolic)
- SMT-LIB emitters: `.nul_free_smtlib`, `.badchars_smtlib`, `.alignment_smtlib`, `.width_fit_smtlib`, `.offset_arith_smtlib`, `.length_fit_smtlib`
- `.payload_fits_smtlib(buffer_size, payload_min) -> String` (back-compat alias for `length_fit_smtlib`)

### `Augure::SmtProcess`

- `.solve(smt_text, solver:, timeout: 10) -> :sat | :unsat | :unknown` (routes through the solver's adapter, see below)
- `.available?(solver) -> bool` - does `solver` resolve to a backend that can run here?
- `.find_solver(candidates = %w[z3 bitwuzla cvc5]) -> String | nil` - the first present backend; `AUGURE_SOLVER`, when set, is tried first

### `Augure::Solvers` (pluggable SMT backends)

The solver is behind a small adapter interface, so z3, bitwuzla, cvc5 or
your own backend are interchangeable. An adapter answers three messages:

- `#name -> String`
- `#available? -> bool`
- `#solve(smt_text, timeout:) -> :sat | :unsat | :unknown` (never raises:
  a missing binary, a timeout or an unreadable answer is `:unknown`)

Shipped adapters: `Solvers::Z3` (`z3 -in`), `Solvers::Bitwuzla`
(`bitwuzla`, query on stdin), `Solvers::Cvc5` (`cvc5 --lang=smt2 -`) and
`Solvers::Generic` (any other binary reading SMT-LIB v2 on stdin). A
verdict is read only from a line that is exactly `sat` or `unsat`.

Every place that takes a solver (`Pipeline.analyze(solver:)`,
`Constraints.check(solver:)`, `SmtProcess.solve(solver:)`, `--solver` on the
CLI) accepts the same values:

| Value | Selects |
|---|---|
| `nil` (default) | no solver: the arithmetic-only path |
| `"z3"`, `"bitwuzla"`, `"cvc5"` (or a symbol) | that backend, found on `PATH` |
| `"/opt/cvc5/bin/cvc5"` | the backend registered for the basename, at that path |
| `"/opt/other/solver"` | the generic adapter on that binary |
| `:auto` (`--solver auto`) | the first available of `$AUGURE_SOLVER`, z3, bitwuzla, cvc5; none installed means arithmetic-only |
| an adapter object | that object (anything answering the interface) |

Select bitwuzla or cvc5:

```sh
augure analyze target.facts --solver bitwuzla
augure analyze target.facts --solver cvc5
AUGURE_SOLVER=cvc5 augure analyze target.facts --solver auto
```

```ruby
Augure::Pipeline.analyze(facts: facts, solver: "bitwuzla")
Augure::Constraints.check({kind: "nul_free", word: 0x4011ab}, solver: "cvc5")
```

A backend that is not installed is not an error and not a pass: the check
falls back to the arithmetic-only path and is labelled `arithmetic-only`,
never `proven`. Register another backend with
`Augure::Solvers.register("yices", MyAdapter)`; `MyAdapter` can subclass
`Solvers::ProcessAdapter` (declare `NAME` and `ARGS`) or implement the
three messages itself.

**What is validated.** The interface, the selection rules and the routing
into the honesty labels are tested without any solver binary
(`spec/augure/solvers_spec.rb`, a stub binary and a fake adapter). A real
run per solver exists in the same spec and is skipped, with the reason,
when that solver is absent: only a solver that is installed where the
suite runs is validated by it. bitwuzla and cvc5 have the adapters and the
documented invocations above; they have not been validated against a real
binary here. bitwuzla targets bit-vector theories: the QF_LIA `length_fit`
query is outside its documented scope and is expected to come back
`:unknown`, which Augure reports as `unknown`, never as a pass.

### `Augure::Pipeline`

- `.analyze(facts:, seed: nil, priors: nil, buffer_size: 256,
  packs: nil, plan: true, buildable: nil, solver: nil) -> {applicable:,
  verified:, ranking:, class_ranking:, buildable_ranking:, candidates:,
  selected:, plan:, explain:}` (`explain` = `{provenance:, chain:}`, see
  docs/explanation-explain-chain.md) (+ `build_constraints:` when the facts
  impose one, + `buildability:` when `buildable:` is given) -
  `packs:` merges technique packs (rules, priors, MCTS transitions);
  `plan: false` skips the MCTS search (the corpus guard uses it);
  `buildable:` lists the techniques the consumer can assemble;
  `solver:` is a solver binary/path (or `:auto` to discover one) that
  turns the numerical checks into real SMT proofs - without it the
  checks stay on the arithmetic path and report `arithmetic-only`.
  `verified[tech]` is `{status:, checks:}` where each check is
  `{kind:, status:, feasible:}` (the registry above); `status` stays
  `:sat`/`:unsat` (the candidate gate), `:unsat` when a check refutes.

### Decision shape: class vs buildable, and candidates

Two officially named rankings are ALWAYS present (no flag needed):

- `class_ranking` - which technique CLASS applies: the pure prior-mean
  order over `applicable`, independent of whether a payload can be
  built. This is what the external corpus measures.
- `buildable_ranking` - the techniques with a usable build layout (the
  consumer's `buildable:` list plus loaded pack `build:` sections) and
  no declared property violating a constraint, in ranking-policy
  order. Without `buildable:` only pack layouts count.

`ranking` is the legacy single list: equal to `class_ranking` without
`buildable:`, buildable-first with it. `candidates` lists every
applicable technique in `ranking` order as
`{technique:, constraints: [...]}`; `constraints` is the pack's
declared `build.constraints` merged with the fact-derived ones
(de-duplicated), each a "Constraint language" object. `build_constraints`
(the legacy per-fact hash) is kept.

```json
{ "schema": "augure/decision@1",
  "class_ranking": ["rop", "got_overwrite"],
  "buildable_ranking": ["got_overwrite"],
  "candidates": [
    {"technique": "got_overwrite",
     "constraints": [{"kind": "nul_free", "slot": null, "word": null, "width": 8}]}] }
```

### Ranking policy

The ranking is deterministic; `selected` is the seeded Thompson draw
on top of it.

1. **Buildable first** (only when the consumer passes `buildable:`):
   a technique is buildable when the consumer lists it or a loaded
   pack ships a `build:` section, AND none of the pack's declared
   `build.properties` violates a `build_constraints` entry. Every
   buildable technique ranks above every non-buildable one, and the
   draw selects among buildable candidates when one exists. A
   technique without a layout stays applicable (auditable) but can
   never be a dead attempt 0. Without `buildable:` this step is off
   and the ranking is the pure prior-mean contract the corpus freezes.
2. **Prior mean**, descending.
3. **Fewer unresolved refs**: among a tie, the technique whose best
   layout leaves fewer fact refs (`gadget:`, `plt_addr:`, `got_addr:`,
   `sym:`, `win`) unsupplied by the facts goes first. Runtime refs
   (`leak:`, `const:`) never count.
4. **Name**, ascending (stable and reproducible).

Build constraints come from the facts, never from a technique name:
a `sink` in the NUL-terminated family (`strcpy`, `strcat`, `stpcpy`,
`sprintf`) yields `nul_free`; a pack whose layout carries embedded
NUL bytes is marked unbuildable under that constraint (with the reason
in `buildability`). `embedded_nul` is derived from the concrete
`const:<int>` words of each build variant (see the build format page);
declaring `build.properties: [embedded_nul]` remains a fallback for a
variant with no concrete word.

### Machine payload contract

`augure analyze --json` emits the decision hash stamped with a stable
schema tag:

```json
{ "schema": "augure/decision@1", "applicable": [...], ... }
```

Consumers (CI, agents, the MCP server) pin `augure/decision@1`; a
breaking change bumps the tag and is documented in the CHANGELOG.

### Taught technique packs

The shipped packs extend the rule table as data (`packs/`, loaded with
`augure analyze --packs DIR` or taught to lictor with
`lictor rule install`): `house_force`, `house_orange`, `house_botcake`,
`unsorted_bin_attack`, `fastbin_hook`, `ret2dlresolve_x86`,
`got_partial_overwrite`, `brop` (the first rule that consumes
`verified("remote")` - an observation anchors it), `ret2partial_overwrite`,
`one_gadget`, `banner_leak`, `got_partial_overwrite_deref`,
`house_of_apple2`, `jop`, `large_bin_attack`, `orw`, `ret2vdso`,
`setcontext_srop`, `uaf_tcache` - plus the canonical `ret2csu_v2`
example: **20 packs** ship. Each carries its rules, knowledge-base
entries, MCTS transition and Beta priors, the author and source as
provenance, and (optionally) `build:` (the assembly order),
`detection:` (the defender side) and `mitre:` (the ATT&CK mapping).
Pack priors fill the gaps of the prior table; a consumer-provided or
outcome-adapted entry always wins. Every shipped pack declares where
its prior comes from (`priors_provenance: {kind: corpus | simulation |
authored, source | rationale}`).

### `Augure::KnowledgeBase`

- `.corpus -> [entry]` (22 documented patterns)
- `.corpus_with(extra) -> [entry]` (seed corpus + technique-pack knowledge)
- `.priors -> {"tech" => [alpha, beta]}` (N=10 pseudo-counts)
- `.transitions -> {"tech" => [unlock, ...]}`
- `#query(text, technique: nil, n_results: 3) -> [{doc:, score:}]`

## MCTS stage model

| Technique | Requires | Provides | Terminal | Base success |
|---|---|---|---|---|
| `fmtstr_leak` | - | libc_base | no | 0.75 |
| `fmtstr_canary` | - | canary | no | 0.70 |
| `ret2plt_leak` | - | libc_base | no | 0.68 |
| `ret2libc` | libc_base | shell | yes | 0.85 |
| `rop` | libc_base | shell | yes | 0.75 |
| `rop_nocontext` | - | shell | yes | 0.25 |
| `ret2plt` | - | shell | yes | 0.75 |
| `shellcode` | - | shell | yes | 0.90 |
| `stack_pivot` | - | pivot | no | 0.60 |
| `ret2plt_leak_big` | pivot | libc_base | no | 0.68 |
| `ret2libc_big` | pivot+libc_base | shell | yes | 0.85 |
| `ret2csu` | - | libc_base | no | 0.70 |
| `dlresolve` | - | shell | yes | 0.55 |
| `got_overwrite` | - | shell | yes | 0.65 |
| `io_uring_register` | - | iouring | no | 0.90 |
| `rds_pin_steal` | iouring | pin_underflow | no | 0.70 |
| `page_free` | pin_underflow | freed_page | no | 0.75 |
| `pagecache_reclaim` | freed_page | pagecache_ctrl | no | 0.65 |
| `io_uring_write` | pagecache_ctrl+iouring | suid_overwrite | no | 0.70 |
| `suid_exec` | suid_overwrite | shell | yes | 0.90 |

The last six are the PinTheft chain (V12 Security), an externally documented
ordering - augure only tests whether the planner reproduces it.

### `Augure::Conformance`

`require "augure/conformance"`. The independent second derivation of the
honesty claims (an audit tool, never part of a decision):

- `.constraints(shapes) -> Report` - re-derives the arithmetic-only
  verdict of each constraint shape and compares it with `Constraints.check`.
- `.solver_labels(shapes) -> Report` - cross-checks the solver verdict
  (`sat`/`unsat`/timeout/garbage) -> `proven`/`refuted`/`unknown` mapping
  of `Constraints.label` against a declarative table.
- `.buildability(facts:, packs:, buildable:, priors:) -> Report` and
  `.compare_decision(decision, facts:, ...)` - re-derive `class_ranking`,
  `buildable_ranking`, `build_constraints` and the `verified` checks of a
  decision (exact Rational prior means, byte-level `embedded_nul`).

`Report` is `{checked:, mismatches: [{subject:, expected:, actual:}], reference:}`
with `ok?`. It needs no solver; what only a solver can certify (a real
`proven`/`refuted`) is outside its scope.

### `Augure::Coverage.discrimination`

`discrimination(entries, priors: nil, margin: 0.05) -> {families:, entries:, total:, margin:}`
measures, per technique family (the entry's documented truth), where the
decision cannot tell techniques apart: `silent`, `tied`, `ambiguous` and
`fact_indistinct` counters next to `correct`. `augure-benchmark <corpus>
--families` prints it as a table. It only measures; it never changes a
verdict, a prior or a corpus entry.

### `Augure::DecisionRate`

`measure(corpus, packs: nil, seeds: 1..20) -> {corpus_entries:, seeds:, paths:, rows:}`
measures the correct-decision rate on a parsed corpus: per path (`builtin`,
and `packs` when packs are given) the top-1, top-3 and
documented-technique-applicable counts and the rate of the bandit's sampled
selection over the seed range, each with a Wilson 95% interval, by suite
and by documented technique. An entry the built-in table is silent on is
listed, not counted. `render_markdown` and `render_text` print it.
`augure-benchmark <corpus> --rate` prints the short form;
`ruby tools/decision_rate.rb [--json | --write | --check]` is the report
tool, and [`docs/decision-rate.md`](decision-rate.md) is the committed
result. The rates are in-sample (the corpus is what the rules were authored
from); read the report's own caveats before quoting a number.
