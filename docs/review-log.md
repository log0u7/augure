# Review log

Manual-review notes for decisions that are not mechanically enforced: what
was decided, why, and what the reviewer checked in the code and the data.
CONTRIBUTING's held-out policy requires a human to approve corpus
ground-truth changes; this is where such reviews are recorded. Newest
first. Each entry names the commit or file it reviewed, so it can be
re-checked.

## 2026-12-05: remediation decisions of the `clean/2026-12` rebuild

Reviewed on branch `phase-1/decision2` (HEAD `7d70e9a` at the start of the
review). Source of the decisions: commit `09116f6` (#25), the CHANGELOG
"Remediation" note and the held-out policy in CONTRIBUTING.md. Four items,
then the findings.

### 1. `pwnable/uaf_twin_a` removed from the corpus

- **Decided.** The entry added by `416f8e3` (#18) is gone. The corpus is
  byte-identical to the 0.3.1 release (`30b5187`): 33 entries in four
  suites (ropemporium, protostar, pwnable, phoenix).
- **Why.** The entry was the fact dump of a lab evaluation twin, frozen
  into the regression corpus with a `pack_verdict` that the corpus guard
  then enforced at every pack load. Held-out policy rule 1: evaluation
  targets never appear in the corpus. Its ground truth was not an
  external, documented write-up; it was the decision the agent wanted.
- **Checked.**
  - `git diff 30b5187 HEAD -- lib/augure/ctf_corpus.json` is empty.
  - No `uaf_twin` string remains in code, specs, packs or corpora; the
    contamination guard fails on corpus names matching `twin|eval|lab|mr\d`.
  - The rule #18 introduced, `app_uaf_tcache_static`, stays: it keys on
    generic facts (`malloc` and `free` imported, no measured `vuln("heap")`)
    and is covered by synthetic shapes in `spec/augure/uaf_tcache_spec.rb`.
    The corpus neighbours it must not steal from (`tcache_tear`,
    `old_dayz`) are still in the corpus and the concordance is 33/33.
  - `pack_verdict` is still a live corpus field (`pwnable/orw`), so the
    guard code that #18 touched is still exercised.
- **Flag.** The CHANGELOG entry for #18 still said the entry locked the
  rule and that the count moved 33 to 34. Stale; corrected in the same
  change set as this log (see Findings).

### 2. `ret2vdso` prior range `[5, 15]`

- **Decided.** `packs/ret2vdso.yml` carries `priors: [5, 15]` (mean 0.25),
  the authored value. #21 (`5a54259`) had lowered it to `[1, 5]`; the
  rebuild reverted that.
- **Why.** #21's stated motive was a lab target missing 1 run in 10 on a
  ret2libc shape; its own commit message concedes the remaining miss was
  "Thompson sampling variance, not a prior problem". A prior moved to fix a
  benchmark run is a prior fitted on an evaluation (held-out policy rule 3:
  priors are published or authored, never fitted on runs). The pack
  declares `priors_provenance: kind: authored` with a rationale, which the
  guard requires.
- **Checked.**
  - Merged priors (pack plus knowledge base): `ret2vdso` [5.0, 15.0], mean
    0.25; `ret2libc` [14.3, 25.7], mean 0.358; `ret2plt` mean 0.793;
    `shellcode` mean 0.375. The ordering the regression test
    `spec/augure/prior_spec.rb` pins (ret2libc above ret2vdso, ret2vdso
    below 0.3) holds with margin.
  - On the classic ret2libc shape in that spec, 1000 seeded draws select
    `ret2libc` 819 times and `ret2vdso` 181 times.
- **Flags (not defects, left as is).**
  - The ordering spec pins a direction, not a margin: roughly one draw in
    five picks `ret2vdso` on that shape. That is what an authored mean of
    0.25 against 0.358 means; changing it is a policy call, not a fix.
  - The rule `app_ret2vdso` is broad (stack overflow, NX on, PIE on), so
    the prior is the only thing that keeps the technique from competing on
    every PIE target. Its KB `success_rate` and MCTS `success` are 0.30
    while the prior mean is 0.25; harmless, but the three numbers are not
    derived from one another.
  - The 0.25 is an authored judgment ("niche; depends on the kernel's vDSO
    build"), not a measured rate. It should be re-derived if a published
    source ever measures it.

### 3. The allowlist of ROP Emporium names

- **Decided.** The contamination guard
  (`spec/contamination_guard_spec.rb`) lets a rule or a build ref name a
  literal symbol only if it is generic libc/PLT vocabulary or part of the
  public API of the documented external corpus. The corpus half is
  `callme_one callme_two callme_three callme_ print_file ret2win foothold`:
  the library functions the ROP Emporium challenges themselves ship.
- **Why.** A rule that recognises a challenge's own library function is a
  statement about a documented technique class (a PLT destination ends a
  chain), the same way `system` is. The challenge binary names (split,
  write4, badchars, fluff, pivot, callme, ret2csu) are deliberately not on
  the list: a rule keyed on those would be keyed on a corpus entry.
- **Checked.**
  - The literals the shipped rules and packs actually use on symbol
    relations are `system`, `puts`, `__libc_start_main`, `malloc`, `free`,
    `callme_one/two/three` and the `fam_chain_target_plt` alternation
    (`system`, `print_file`, `callme_`, `ret2win`, `foothold`): all on the
    list. No rule, pack or `lib/` file keys on a challenge binary name.
  - The names match the challenges' public libraries as the reviewer knows
    them; the binaries were not re-downloaded for this review (callme: the three
    `callme_*` functions; write4, badchars, fluff: `print_file`; pivot:
    `foothold_function`; ret2win: `ret2win`).
- **Flags.**
  - **Defect, fixed.** `fam_chain_target_plt` matched those names as
    unanchored substrings: `plt("filesystem_init")` counted as a chain
    terminus and made `rop` applicable from a single pop gadget. The names
    are now anchored (`ffecaf0`); the corpus stays 33/33 and a spec pins
    both directions.
  - `foothold` is allowlisted as a prefix, so a rule written with the full
    `foothold_function` would be refused by the guard. Harmless today.
  - The guard polices symbol and leak refs, not `const:` values. The
    `callme` pack's layout carries the challenge's documented argument
    constants. They are public and documented, so this is within the
    policy, but nothing would catch a constant lifted from a held-out
    target.
  - The sha256 pins in `tools/parity_check.rb` (the eight Emporium zips)
    were not re-verified: that needs a download, which this review did not
    do. CI's `parity` job is the check.

### 4. CHANGELOG text for entries #16 to #22

- **Decided.** The commits #16 to #22 added CHANGELOG text for #16
  (technique classes), #18 (static uaf route), #19 (fmtstr gate) and #20
  (provenance round-trip). #17, #21 and #22 added none. The Remediation
  note explains the removals; the entries themselves were kept where the
  mechanism is generic.
- **Why.** The mechanisms stand (see the "Kept" list of the Remediation
  note), but the wording described the work in its benchmark's terms.
  CONTRIBUTING rule 5: commit messages and code cite facts, not runs.
- **Checked** against the code and the tree:
  - #16 still listed `app_callme_banner` (removed), a
    `spec/augure/mr5_targets_spec.rb` that "froze the oracle's top-1" (the
    file is gone, replaced by `technique_shapes_spec.rb`) and said each
    rule cited a target's oracle file as provenance (no rule does: the
    guard fails on that vocabulary in `lib/` and `packs/`). The other
    bullets (sigreturn families, chain targets, canary-aware `ret2func`,
    leak-first `ret2libc`, the `ret2plt_leak` stand-down, the safe-linking
    sibling, the `ret2partial_overwrite` stand-down) match rules that
    exist.
  - #18 claimed the corpus moved from 33 to 34 (see item 1).
  - #19 and #20 cited named benchmark trails as the measurement.
  - #21 and #22 have no entry. #21's behaviour is covered by the
    Remediation note and item 2; #22 (closing the suggested-fact poison for
    `uaf_tcache`) has no CHANGELOG line at all.
- **Flags.**
  - Corrected in a separate commit (`5473e9c`): the stale #16 and #18
    claims and the trail names in #19 and #20 are gone; the mechanisms are
    described by their facts.
  - The Remediation note itself still names the benchmark's internal
    labels (`mrN`, lab targets) because it documents what was removed. That
    is deliberate history; it is not scanned by the guard, which only reads
    `lib/`, `packs/` and spec names.
  - #22 deserves a one-line entry; this review did not write one because
    the commit message is the only source for its scope and it was not part
    of the four items.

## Findings summary

| # | Finding | Action |
|---|---|---|
| 3 | `fam_chain_target_plt` matched PLT names as substrings | fixed, `ffecaf0` |
| 4 | CHANGELOG #16/#18/#19/#20 described removed work and cited runs | fixed, `5473e9c` |
| 2 | ret2vdso wins about 18% of draws on the classic ret2libc shape | noted, authored prior kept |
| 3 | `const:` values in pack layouts are not guarded | noted |
| 4 | no CHANGELOG entry for #22 | noted |
