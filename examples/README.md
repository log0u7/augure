# Examples

Replayable, end-to-end examples: facts in, decision out. One example per
technique family Augure decides, nineteen in all. Every input is a small
synthetic fact file written for this directory; none of them is a corpus
target, a held-out target or a real flag.

Replay all of them:

```sh
ruby examples/replay.rb            # facts, then the decision, per example
ruby examples/replay.rb --quiet    # one line per example
ruby examples/replay.rb rop srop   # only these families
```

`replay.rb` runs the real CLI (`exe/augure analyze <file> --json --seed 1`,
plus `--packs packs` where the table says so) and exits non-zero when a
decision differs from the one recorded in `examples.json`.
`spec/examples_spec.rb` runs the same check in the suite, so an example
cannot silently rot.

One example by hand:

```sh
augure analyze examples/rop.facts --seed 1
augure analyze examples/orw.facts --packs packs --seed 1
```

## Built-in rules

These families are decided by the built-in rules table
([reference](../docs/reference.md#rules-table-applicability)).

| Family | Facts | What the facts say |
|---|---|---|
| `ret2func` | `ret2func.facts` | stack overflow, no PIE, a win-style function |
| `ret2plt` | `ret2plt.facts` | stack overflow, NX on, no PIE, `system` imported |
| `ret2libc` | `ret2libc.facts` | stack overflow, the libc is known |
| `rop` | `rop.facts` | stack overflow, NX on, register control and a write primitive |
| `srop` | `srop.facts` | stack overflow, a sigreturn gadget carrying the syscall |
| `ret2csu` | `ret2csu.facts` | stack overflow, NX on, the `__libc_csu_init` gadgets |
| `stack_pivot` | `stack_pivot.facts` | stack overflow, little stack, an `xchg` pivot |
| `shellcode` | `shellcode.facts` | stack overflow, NX off, no canary |
| `ret2dlresolve` | `ret2dlresolve.facts` | NX on, no PIE, lazy binding, writable relocations |
| `ret2plt_leak` | `ret2plt_leak.facts` | NX on, PIE on, `puts` imported, register control |
| `fmtstr_write` | `fmtstr_write.facts` | a format-string vulnerability |
| `fmtstr_leak` | `fmtstr_leak.facts` | a format-string vulnerability with a read primitive |
| `got_overwrite` | `got_overwrite.facts` | stack overflow, NX on, a GOT slot to retarget, RELRO not full |
| `heap_tcache` | `heap_tcache.facts` | heap vulnerability, tcache allocator |
| `heap_fastbin` | `heap_fastbin.facts` | heap vulnerability, glibc before tcache |
| `heap_overwrite` | `heap_overwrite.facts` | heap vulnerability, dlmalloc |

`fmtstr_leak.facts` also makes `fmtstr_write` applicable; the ranking puts
`fmtstr_leak` first.

## Shipped technique packs

These need `--packs packs` (the replay passes it). Without the pack layer
the technique is not applicable, and the spec checks that.

| Family | Facts | What the facts say |
|---|---|---|
| `orw` | `orw.facts` | a seccomp control call was read, NX off: open/read/write |
| `ret2vdso` | `ret2vdso.facts` | stack overflow, NX on, PIE on, canary on |
| `uaf_tcache` | `uaf_tcache.facts` | use-after-free on a tcache allocator |

## Tutorial inputs

`ret2win.facts` and `split.facts` are the two inputs the
[tutorial](../docs/tutorial.md) and the CLI specs use. They are not part of
the replayed set.

## Adding one

Write `<family>.facts` (a `//` comment line first, then the facts), add an
entry to `examples.json` with the decision you expect, and add a row to the
table above. The spec fails if a facts file is in none of the three places,
or if the facts duplicate a corpus entry.
