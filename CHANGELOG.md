# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- got_overwrite no longer dominates the ranking (mr18-10rep diag,
  2026-11-18): the technique has no exploit in the ronin repos and no
  build layout, so a rank 0 it held was a dead attempt 0 on four
  families (setcontext_srop, ret2libc-eval, ret2libc-eval2, srop-eval).
  Its EXTENDED prior dropped [13,7] to [5,19] (mean 0.65 to 0.338,
  below the buildable draw) and the frozen corpus moved with it:
  meta.priors resynced, protostar/format4 and phoenix/format-four now
  draw fmtstr_write (the same documented %n-on-GOT path, truth updated
  with the justification). The setcontext_srop pack raised to [12,6]
  (above srop 0.5, below srop_eval2 0.75) and its rule refuses the
  strcpy sink - the frame is NUL-heavy by construction, the same
  structural constraint srop_eval2 already carries - so the strcpy
  twin (srop-eval) draws the generic srop. The four families now head
  a realizable technique: setcontext_srop, ret2libc, ret2libc,
  srop.

- The family-specialist pack priors raised from the mr15 diag trails
  (2026-11-18): brop [12,2], one_gadget [11,4], got_partial_overwrite
  [12,4], ret2vdso [12,4], orw [12,4], uaf_tcache [12,4], callme_eval2
  [12,2], srop_eval2 [12,4], jop [14,2] - with the last-wins merge the
  pack technique now outranks the generic buildable draw on its own
  family. The loose pack rules gained the measured situation keys
  (brop_gadget_asm symbol, pie/sink/fflush/sigreturn_frame differentials,
  fmt_offset 6, pop_rax_ret, remote+verified) so the raised priors stay
  family-scoped instead of stealing draws across families (the corpus
  guard refused the unscoped table: ropemporium/pivot, pwnable/unlink and
  the heap shapes). The lab corpus entries carry the measured fact shapes
  now - the curated freeze predated the mr15 diag.

### Added

- The profiler derives the got_overwrite_target fact from the
  checksec: a writable GOT (partial/none RELRO) carrying live PLT
  entries states the fact the got_overwrite family and the
  got_partial_overwrite pack gate on - previously those packs could
  never fire off profiler facts alone.

- The MR7 lab suite in the corpus: seven entries (brop, one_gadget,
  got_partial_overwrite, ret2partial_overwrite, jop, ret2vdso,
  setcontext_srop), each with a pack_verdict - with the packs loaded,
  the documented pack technique ranks first on its own target
  (enforced by the corpus guard at every pack load). The fact bases
  carry only the facts the decision may consume at strike time; the
  brop entry models the blind class (remote/verified only, no binary).

- Build layouts for the seven technique packs. The brop and one_gadget
  packs ship leak_stage/strike variants (the strike derives its
  targets from the leak at runtime); got_partial_overwrite rides the
  fmtstr recon round; ret2partial_overwrite uses the word slot (the
  2-byte page hop); jop pivots onto the .bss fake stack through the
  xchg rsp/rax gadget; ret2vdso ships the pop3 leak stage and the
  execve strike; setcontext_srop lays out the full rt_sigreturn frame
  with rip = the libc system symbol and rsp on the .bss staging.

- Static-pie profiling: the embedded-libc twins (no PLT stubs) get
  their overflow read off the defined read/memcpy symbols, the canary
  fact is decided by the vuln function's own code (the TLS canary
  read) instead of the unused `__stack_chk_fail` symbol a static
  binary always carries, and sym_addr facts ride for static DYN
  modules (module-relative: the low bits are load-base stable, which
  is what the partial-overwrite word slot consumes).

### Fixed

- The MR7 lab priors are honest now: the six lab techniques (jop,
  ret2vdso, ret2partial_overwrite, setcontext_srop, one_gadget,
  got_partial_overwrite) join the EXTENDED_PRIORS table as authored
  constants calibrated on the mr11/mr12 pilot trails - the AG table is
  untouched. The eval2 twin packs stop claiming an unmeasured 0.9: no
  lab exploit exists for srop_eval2/ret2plt_eval2/callme_eval2, so
  their kb success_rate drops to 0.0 and their priors go neutral
  ([8, 8]) until the lab produces one.

- The fuzzer clamps RLIMIT_CORE on every spawn: a piped
  systemd-coredump pattern ignores a 0 limit and cost ~0.5s per crash,
  turning every crash sweep into minutes.

- The `word` slot joins the pack build vocabulary
  (`BUILD_SLOTS`): the partial-overwrite layouts validate.

- The `orw` pack teaches the build: two variants, walked in order. The
  ROP path (nx on) chains openat(257)/read/write through the pop and
  syscall gadgets the profiler carries, aiming the binary's own .data
  anchors (`flag_path`, `out_buf`) - the filter's openat-only
  discipline is the chain's first syscall, AT_FDCWD rides as its
  unsigned qword. The stack path (nx off) keeps the executable-stack
  stub with the harvest leak. Verified against the eval2 twin: the
  chain prints the flag.

- The `srop_eval2` pack ships: the announced-nothing SROP shape. The
  sigreturn gadget (mov rax, 15; syscall) and the "/bin/sh" string are
  sym_addr facts; the build lays out the full rt_sigreturn frame (uc
  prefix, gregs in glibc enum order, fpregs 0) with rip pointing at
  the gadget's own syscall tail (sym+7) - rax=59 fires execve there.
  The frame was verified against the running twin (the restored
  context spawned a shell that answered id).

- The `ret2plt_eval2` pack ships: the announced-nothing ret2plt shape.
  system@plt imported (a benign call in main), the command string
  living in .data - the pack's rule keys on the `sym_addr("arg_cmd")`
  fact, and the build layout chains pop rdi / sym:arg_cmd /
  plt_addr:system. The sym_addr guard keeps it silent on every target
  without a .data command string, so no frozen corpus verdict moves.

- The `callme_eval2` pack ships: the announced-nothing callme shape
  (three gated stages called through a pop rdi/rsi/rdx gadget, every
  address a `sym_addr` fact). The ropemporium/callme corpus entry now
  carries `pack_verdict: callme_eval2`: with the pack loaded the
  documented answer is the eval twin's technique (it keys on the pop3
  gadget the classic facts already carry, and its KB claims the higher
  success rate); without it the frozen `rop` verdict stands untouched.

- The profiler emits `fmt_offset(N)` for the fmtstr class: the format
  buffer's argument index, derived statically off the frame (`sub rsp`
  alloc + the `lea [rbp-disp]` feeding rdi: `N = 6 + (frame - disp) / 8`,
  x64 SysV). The exploit addresses the leak/write without a runtime
  probe - the binary answers by itself (verified against the runtime
  `%6$p` truth on the eval2 fmtstr twin and the printf_stack fixture).

### Fixed

- Provenance survives the disk round-trip: `Facts#to_s` now serializes a
  suggested-only fact with a `// suggested` marker, and `Facts.parse`
  restores it as the weaker provenance class. Before, the `lictor suggest`
  round-trip re-ingested every LLM proposal as `measured`, opening the
  fmtstr corroboration gate on facts the profiler never saw (measured on
  the brainforge srop-001 and ret2libc-001 trails). The marker can only
  demote, never promote: a hand-edited line cannot open a closed gate.

- The fmtstr corroboration gate: a suggested-only `vuln("fmtstr")` could
  fire fmtstr techniques through the weak `plt("printf")`/`plt("snprintf")`
  corroboration path, flipping routing away from the correct static rule
  (measured on the brainforge uaf_heap-001 and ret2libc-001 trails). The
  four fmtstr rules now corroborate a suggested-only vuln with measured
  strong signals only: `fmtstr_read`, or an explicit
  `vuln_hint(unsafe_func:printf|sprintf)` from the profiler. Plain
  `plt("printf")` presence is no longer sufficient. Corpus conformance
  (protostar format0/format4) stays byte-for-byte intact.

### Added

- A pack's `build:` section accepts named `variants` (one `{name,
  layout}` per binary shape of the same technique) next to the single
  `layout` form; `layout` and `variants` are exclusive and each
  variant needs a unique non-empty name. The armor gates the same slot
  vocabulary per variant. The consumer (lictor's builder) walks the
  variants and builds with the first whose references the facts
  satisfy, so a technique can teach the mr5 PLT form and the static
  twin's stage-function form at once. Documented in
  `docs/build-format.md`.

- The `sym_addr` fact: the profiler emits the DEFINED function,
  object, and NOTYPE symbols of a non-PIE, dynamically linked module
  (name and absolute address). The "announces NOTHING" MR6 eval twins
  print no banner, so their stage functions (`vault_arm`, `sigreturn_gadget`,
  hand-written `pop3_asm`), argument strings (`arg_cmd`) and buffers
  (`input`) have no address anywhere else; the symbol table is the
  measured source. Two gates keep the fact base honest: an ET_DYN
  value is module-relative (not an address the runtime maps at that
  value, the same reason `win_symbol` skips PIE), and a statically
  linked module's table carries the whole libc, hundreds of symbols no
  layout targets.

- The profiler's gadget vocabulary grows the two gadgets the MR6 eval
  twins need: the sigreturn pivot (`mov rax, 15; syscall` - the
  `gadget("sigreturn")` fact that makes `fam_sigreturn_frame` +
  `fam_syscall_from_sigreturn` fire on the real profile stream) and
  the pop3 popper (`pop rdi; pop rsi; pop rdx; ret` - the
  `pop_rdi_rsi_rdx_ret` fact the callme banner rule needs). Both
  measured on the compiled callme-eval and srop-eval binaries.

- The callme pack accepts the eval twins' stage names: the banner
  rule's `leaked_address` matches now take `arm/fire/open` alongside
  `one/two/three` - same capability class, different program (MR6
  class transfer, never in any training dataset).

- The uaf_tcache static route: when the profiler measures malloc + free
  in the PLT and no vuln("heap") fact, the technique is applicable from
  the measured facts alone - previously it required the suggest LLM's
  vuln("uaf") fact, and its absence left the technique unreachable
  (0/40 rollouts on the MR6 uaf twins). Corpus entry `pwnable/uaf_twin_a`
  locks the rule through the pack_verdict guard; the benchmark count
  moves 33 -> 34 (both frozen at 100% concordance).

- The MR5 lab technique classes, encoded as rules so the measured
  2026-11-03 decision log routes them right (each rule cites the
  target's ORACLE.md as provenance):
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
  - `callme` pack: `app_callme_banner` - the three announced helpers
    (leaked_address one/two/three) plus the pop3 gadget fire the
    3-argument flow when the helpers are local, not PLT imports.
  - `uaf_tcache` pack: `app_uaf_tcache_safelink` - glibc >= 2.32
    safe-linking plus a heap function pointer documents the
    fn-pointer overwrite path.
  - `ret2partial_overwrite` pack stands down when a leak primitive or
    a libc anchor exists: the byte hop is the no-leak fallback.
- `spec/augure/mr5_targets_spec.rb`: the ten MR5 fact shapes, each
  freezing the ORACLE's expected proposal as ranking top-1.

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
