# The explain chain: from a fact to a plan

*Explanation. Why a decision can be traced end to end, and what each link
claims and does not claim.*

A decision is only auditable if each selected technique can be walked back
to the facts and sources that justified it. `explain.chain` makes that walk
explicit. It stops at the plan: what the recipe then does at runtime belongs
to the consumer (Lictor), not to Augure, which decides and never executes.

```
fact (+ provenance) -> rule (+ source:) -> prior (+ provenance) -> ranking / plan
```

## The shape

`explain.provenance` (the original block) is unchanged. `explain.chain` is
added next to it, one entry per applicable technique:

```json
"explain": {
  "provenance": { "ret2plt": [{"rule": "app_ret2plt", "evidence": [["plt", "system"]], "...": "..."}] },
  "chain": {
    "ret2plt": {
      "rules": [{
        "rule": "app_ret2plt",
        "origin": null,
        "source": "<the rule's source: text>",
        "facts": [
          {"fact": ["vuln", "sof"],    "provenance": ["measured"]},
          {"fact": ["pie", "false"],   "provenance": ["suggested"]},
          {"fact": ["nx", "true"],     "provenance": ["default"]}
        ]
      }],
      "prior": {"alpha": 31.7, "beta": 8.3, "mean": 0.7925,
                "provenance": {"kind": "simulation", "source": "..."}},
      "ranking": {"rank": 1, "class_rank": 1, "buildable_rank": null,
                  "selected": true, "plan_step": 1}
    }
  }
}
```

## What each link means

**Fact provenance** is what the fact store actually records, nothing
invented:

- `measured`: read from a profiler, harvest or consumer fact base.
- `suggested`: entered through the weaker suggested class; it can never open
  a gate that needs a measured fact (`corroborated` conditions).
- `default`: nobody stated the fact; a closed-world default
  (`Rules::DEFAULTS`) stands in. Visible so an auditor sees that `nx` was
  assumed, not observed.
- `derived`: the conclusion of another rule, not a stated fact.

A fact stated in both classes lists both. Augure's store has no separate
`static`/`observed`/`verified` fact class today: those distinctions live in
the profiler that produced the facts and in the `verified` block, and are
not re-labelled here.

**Rule** is the rule id, its `origin` (the pack technique, or `null` for the
built-in table) and its `source:` text: the justification written with the
rule. Sibling rules sharing a head each appear, with their own facts.

**Prior** is the effective alpha/beta the ranking used and where it comes
from: the shipped table's declared provenance (`simulation`, `authored`), a
pack's `priors_provenance`, or `consumer` when the caller passed `priors:`.
The shipped value also includes the knowledge-base pseudo-counts, so the
number is the effective one, while the provenance names the base table.

**Ranking** gives the position in `ranking` (the decision's order),
`class_ranking`, and `buildable_ranking` (`null` when not buildable), whether
the technique was `selected`, and its `plan_step` (`null` when not on the
plan, or when `plan: false`).

## Reading it as an auditor

The chain is built from the decision's own data, never recomputed, so it
cannot disagree with `ranking`, `selected` or `plan`. To challenge a
technique, follow its chain backwards: is the prior's provenance acceptable,
is the rule's `source:` a real justification, and is every fact it relied on
`measured` rather than `default` or `suggested`.
