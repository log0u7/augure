# frozen_string_literal: true

module Augure
  # The corpus read backwards (the defender side): re-decide every
  # entry against a HARDENED fact set and report which techniques die,
  # which survive. The auditability doc's "the model read backwards"
  # as a command: flip nx/relro/canary/pie, watch the rules die, and
  # the remaining applicable techniques are the attacker's next moves.
  module Coverage
    module_function

    # entries: corpus-shaped ({suite:, name:, facts:}). flips: {predicate
    # => value-or-nil} - a value REPLACES every existing fact of that
    # predicate (hardening is an override); nil REMOVES them (the
    # speculative turn-off).
    def report(entries, flips:, priors: nil)
      priors ||= Pipeline.default_priors
      out = {entries: [], died: {}, gained: {}, survived_count: 0}
      Array(entries).each do |entry|
        facts = Facts.parse(entry["facts"])
        before = Pipeline.analyze(facts: facts, priors: priors, plan: false)[:applicable]
        hardened = with_flips(facts, flips)
        after = Pipeline.analyze(facts: hardened, priors: priors, plan: false)[:applicable]
        lost = before - after
        found = after - before
        lost.each { |t| out[:died][t] = out[:died].fetch(t, 0) + 1 }
        found.each { |t| out[:gained][t] = out[:gained].fetch(t, 0) + 1 }
        out[:survived_count] += 1 if before == after
        out[:entries] << {suite: entry["suite"], name: entry["name"], before: before,
                          after: after, lost: lost, gained: found,
                          hardened_facts: hardened.to_s}
      end
      out
    end

    # Default margin below which two prior means count as ambiguous.
    AMBIGUITY_MARGIN = 0.05

    # Where Augure legitimately fails to DISCRIMINATE, per technique family
    # (the family of an entry is its documented truth). Pure measurement:
    # it never alters an entry, a verdict or a prior. Per entry:
    #
    #   silent          the built-in table derives no technique (the pack
    #                   layer owns it): nothing to discriminate with
    #   tied            top-1 and top-2 share the exact prior mean, so the
    #                   order is the name tie-break, not evidence
    #   ambiguous       the top-1/top-2 prior-mean gap is under +margin+
    #   fact_indistinct the truth has NO evidence fact that some rival
    #                   lacks: the facts cannot prefer it, only the prior
    #                   can (rival evidence is a superset of its own)
    #   correct         ranking.first is the documented truth
    #
    # @param entries [Array<Hash>] corpus-shaped ({suite:, name:, facts:, truth:})
    # @return [Hash] {families: {family => counters}, entries: [...], total: counters}
    def discrimination(entries, priors: nil, margin: AMBIGUITY_MARGIN)
      priors ||= Pipeline.default_priors
      rows = Array(entries).map do |entry|
        decision = Pipeline.analyze(facts: entry["facts"], priors: priors, plan: false)
        evidence = decision[:explain][:provenance].transform_values do |provs|
          provs.flat_map { |p| p[:evidence] }.uniq
        end
        means = decision[:ranking].to_h { |t| [t, Pipeline.selector(priors: priors).mean(t)] }
        entry_discrimination(entry, decision[:ranking], means, evidence, margin: margin)
      end
      {families: aggregate(rows), entries: rows, total: counters(rows), margin: margin}
    end

    # One entry's discrimination row. Pure (ranking, prior means and the
    # per-technique evidence facts are inputs), so the metric is specced
    # on synthetic values.
    def entry_discrimination(entry, ranking, means, evidence, margin: AMBIGUITY_MARGIN)
      truth = entry["truth"]
      top, runner = ranking.first(2)
      gap = runner ? means.fetch(top) - means.fetch(runner) : nil
      truth_evidence = Array(evidence[truth])
      rivals = ranking - [truth]
      indistinct = !truth.nil? && ranking.include?(truth) && !rivals.empty? &&
        rivals.any? { |r| (truth_evidence - Array(evidence[r])).empty? }
      {suite: entry["suite"], name: entry["name"], family: truth || "(none)",
       applicable_count: ranking.size, top: top, runner_up: runner, gap: gap,
       silent: ranking.empty?, tied: !gap.nil? && gap.abs < 1e-12,
       ambiguous: !gap.nil? && gap < margin,
       fact_indistinct: indistinct,
       fact_indistinct_from: indistinct ? rivals.select { |r| (truth_evidence - Array(evidence[r])).empty? } : [],
       correct: ranking.empty? ? Array(entry["applicable"]).empty? : top == truth}
    end

    def counters(rows)
      {n: rows.size, correct: rows.count { |r| r[:correct] }, silent: rows.count { |r| r[:silent] },
       tied: rows.count { |r| r[:tied] }, ambiguous: rows.count { |r| r[:ambiguous] },
       fact_indistinct: rows.count { |r| r[:fact_indistinct] }}
    end

    def aggregate(rows)
      rows.group_by { |r| r[:family] }.transform_values { |rs| counters(rs) }
        .sort_by { |fam, c| [-(c[:silent] + c[:ambiguous] + c[:fact_indistinct]), fam] }.to_h
    end

    # The per-family report as text (augure-benchmark --families).
    def render_discrimination(result)
      lines = ["  family             n correct silent  tied ambiguous  indist."]
      (result[:families].to_a + [["TOTAL", result[:total]]]).each do |fam, c|
        lines << format("  %-16s %3d %7d %6d %5d %9d %8d", fam, c[:n], c[:correct], c[:silent], c[:tied],
          c[:ambiguous], c[:fact_indistinct])
      end
      lines << format("  (ambiguous: top-1/top-2 prior-mean gap < %.2f; indist.: truth has no evidence fact a rival lacks)",
        result[:margin])
      lines.join("\n")
    end

    # Replace-or-remove every fact of a flipped predicate. The flip is
    # the HARDENING decision: one value per predicate, decided by the
    # operator, not appended noise.
    def with_flips(facts, flips)
      return facts if flips.nil? || flips.empty?

      dropped = Facts.new
      kept = Facts.new
      facts.each do |(name, tuple)|
        (flips.key?(name) ? dropped : kept).add(name, *tuple)
      end
      flips.each do |name, value|
        next if value.nil?

        arity = Facts::SCHEMA.fetch(name)
        kept.add(name, *([value] * arity))
      end
      kept
    end
  end
end
