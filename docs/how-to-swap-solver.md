# How to: plug a real SMT solver

Assumes augure is installed. Goal: route the numerical checks through z3,
bitwuzla or cvc5 instead of the arithmetic fast path.

## 1. Install a solver

```sh
apt install z3          # or brew install z3
# bitwuzla and cvc5 have upstream binaries
```

## 2. Emit the SMT-LIB and solve it

```ruby
require "augure"

smt = Augure::Verifier.payload_fits_smtlib(256, 40)
puts smt
# (set-logic QF_LIA)
# (declare-const length Int)
# (declare-const buffer Int)
# (assert (= buffer 256))
# (assert (= length 40))
# (assert (<= length buffer))
# (check-sat)

status = Augure::SmtProcess.solve(smt, solver: "z3")
# => :sat
```

`SmtProcess` hands the query to a solver adapter (`Augure::Solvers`):
z3 is driven through `-in` and cvc5 through `--lang=smt2 -` so they read
the query from stdin; bitwuzla and any other binary are run as-is (they
should read SMT-LIB v2 from stdin). `SmtProcess.find_solver` returns the
first of z3 / bitwuzla / cvc5 on `PATH`, or `nil`. To pick a backend, or to
plug your own, see "`Augure::Solvers`" in the [reference](reference.md).

For byte and address questions, reach for the **constraint language**
(`Augure::Constraints`, docs/reference.md) rather than a hand-written
query: it emits QF_BV for `nul_free`, `badchars`, `alignment`,
`width_fit` and `offset_arith`, and returns an honest status
(`proven` / `refuted` / `unknown` / `arithmetic-only`):

```ruby
Augure::Constraints.check({kind: "nul_free", word: 0x4011ab}, solver: "z3")
# => { kind: "nul_free", status: :refuted, feasible: false }  (0x40_11_ab has a 0x00 high byte)
```

To run the whole decision through a solver, pass `solver:` to the
pipeline (or `--solver z3` / `--solver auto` on the CLI):

```ruby
Augure::Pipeline.analyze(facts: File.read("target.facts"), solver: "z3")
```

The contract is text-in, status-atom-out:

| Return | Meaning |
|---|---|
| `:sat` | constraint satisfied |
| `:unsat` | constraint violated |
| `:unknown` | solver missing, timed out, or answered garbage |

`:unknown` is deliberate: a verification *failure* must be visible and
logged, never a crash. Treat `:unknown` as "do not claim verified".

## 3. Solver options

```ruby
Augure::SmtProcess.solve(smt, solver: "bitwuzla", timeout: 5)
```

- `solver` - a name (`"z3"`, `"bitwuzla"`, `"cvc5"`), a path, `:auto`, or an
  adapter object; any other binary reading SMT-LIB v2 on stdin is run as-is.
- `timeout` - seconds (default 10). Expiry returns `:unknown` and kills the
  child process.

## 4. Which path should you use?

The arithmetic fast path answers the same questions without a subprocess:

| | arithmetic | SMT solver |
|---|---|---|
| latency | nanoseconds | milliseconds (process spawn) |
| dependencies | none | solver binary |
| audit value | provable by inspection | provable by solver certificate |

Default to arithmetic; reach for the solver when a check outgrows integer
arithmetic (bit-vectors, arrays, string constraints). The corpus spec pins
both paths to the same answers, so switching never silently changes a
verdict.

## Troubleshooting

- **`:unknown` with a solver installed** - run the emitted text manually:
  `z3 < smt.txt` and read its stdout. Augure only
  parses a bare `sat`/`unsat` token; solver banners are fine, they are
  ignored.
- **Permission denied** - the solver path is not executable; give the
  absolute path.
