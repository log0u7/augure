# augure-profiler

Binary profiler for the [augure](https://github.com/log0u7/augure) decision
layer: ELF in, Datalog facts out. It reads the binary with metasm (checksec
protections, PLT imports, unsafe-symbol hints, semantically classified
gadgets) and never executes it. The profiler speaks facts; augure decides.

```sh
augure-profile ./target -o target.facts
augure analyze target.facts
```

Released in lockstep with the `augure` gem (same version). See the
[main repository](https://github.com/log0u7/augure) for the fact schema and
the documentation.

License: MIT.
