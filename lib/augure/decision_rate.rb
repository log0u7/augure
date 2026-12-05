# frozen_string_literal: true

require "digest"
require "json"

module Augure
  # The correct-decision rate of Augure on the external documented corpus:
  # a measured, re-runnable number instead of a claim.
  #
  # For every corpus entry the engine decides on the entry's facts, and the
  # decision is compared with the entry's documented technique (`truth`).
  # Two paths are measured, because the product has two layers:
  #
  #   builtin  the built-in rules table only. An entry the table derives
  #            nothing for is `silent` (the pack layer owns it) and is left
  #            out of this path's denominators, never counted as correct.
  #   packs    the built-in table plus the shipped technique packs: every
  #            entry has a decision.
  #
  # Metrics, per path:
  #
  #   top1       ranking.first is the documented technique (deterministic)
  #   top3       the documented technique is in the first three
  #   in_set     the documented technique is among the applicable ones
  #   selected   the bandit's draw (`decision[:selected]`) is the documented
  #              technique, averaged over a fixed seed range: the rate a
  #              consumer sees when it takes the sampled selection
  #
  # Each rate carries a Wilson 95% interval, because n is small.
  #
  # What this is NOT. The corpus is the documented set the built-in rules
  # and priors were authored from. A rate here is the concordance of the
  # product with the documented techniques it was written against, an
  # in-sample measure. It says the shipped decision layer reproduces its
  # reference answers (a regression and honesty gate); it does not estimate
  # accuracy on unseen binaries.
  module DecisionRate
    module_function

    DEFAULT_SEEDS = (1..20)
    Z95 = 1.959964

    # @param corpus [Hash] a parsed corpus ({"meta" => ..., "suites" => ...})
    # @param packs [Array<Pack>, nil] the shipped packs; nil skips the packs path
    # @param seeds [Range, Array<Integer>] the seeds the sampled selection runs on
    # @return [Hash] plain data, stable for a given corpus, code and seed set
    def measure(corpus, packs: nil, seeds: DEFAULT_SEEDS)
      priors = corpus.dig("meta", "priors")
      seeds = seeds.to_a
      entries = corpus["suites"].flat_map { |_, es| es }
      rows = entries.map { |e| row(e, priors, packs, seeds) }
      {
        corpus_entries: rows.size,
        seeds: [seeds.first, seeds.last, seeds.size],
        paths: {
          "builtin" => summarize(rows, "builtin", silent_rows: true),
          "packs" => packs ? summarize(rows, "packs", silent_rows: false) : nil
        }.compact,
        rows: rows
      }
    end

    def row(entry, priors, packs, seeds)
      r = {suite: entry["suite"], name: entry["name"], truth: entry["truth"]}
      r["builtin"] = decide(entry, priors, nil, seeds)
      r["packs"] = decide(entry, PackLoader.priors_with(packs, priors), packs, seeds) if packs
      r
    end

    def decide(entry, priors, packs, seeds)
      opts = {facts: entry["facts"], priors: priors, plan: false}
      opts[:packs] = packs if packs
      base = Pipeline.analyze(**opts)
      truth = entry["truth"]
      sampled = seeds.count { |s| Pipeline.analyze(**opts, seed: s)[:selected] == truth }
      {
        silent: base[:applicable].empty?,
        top1: base[:ranking].first == truth,
        top3: base[:ranking].first(3).include?(truth),
        in_set: base[:applicable].include?(truth),
        selected: sampled,
        selected_of: seeds.size
      }
    end

    # Counters and rates for one path over the rows that have a decision.
    def summarize(rows, path, silent_rows:)
      silent = silent_rows ? rows.select { |r| r[path][:silent] } : []
      scored = rows - silent
      out = {entries: rows.size, silent: silent.map { |r| "#{r[:suite]}/#{r[:name]}" }, decided: scored.size}
      %i[top1 top3 in_set].each { |m| out[m] = rate(scored.count { |r| r[path][m] }, scored.size) }
      out[:selected] = rate(scored.sum { |r| r[path][:selected] }, scored.sum { |r| r[path][:selected_of] })
      out[:by_suite] = group(scored, path) { |r| r[:suite] }
      out[:by_family] = group(scored, path) { |r| r[:truth] }
      out[:draw_disagrees] = scored.reject { |r| r[path][:selected] == r[path][:selected_of] }.map do |r|
        {entry: "#{r[:suite]}/#{r[:name]}", truth: r[:truth], selected: r[path][:selected], of: r[path][:selected_of]}
      end
      out
    end

    def group(rows, path, &key)
      rows.group_by(&key).sort.to_h do |k, rs|
        [k, {n: rs.size, top1: rs.count { |r| r[path][:top1] },
             selected: rate(rs.sum { |r| r[path][:selected] }, rs.sum { |r| r[path][:selected_of] })}]
      end
    end

    def rate(hits, total)
      lo, hi = wilson(hits, total)
      {hits: hits, total: total, rate: total.zero? ? nil : (hits.to_f / total).round(4), ci95: [lo, hi]}
    end

    # Wilson score interval, rounded; [nil, nil] for an empty sample.
    def wilson(hits, total, z: Z95)
      return [nil, nil] if total.zero?

      p = hits.to_f / total
      denom = 1 + z * z / total
      centre = (p + z * z / (2 * total)) / denom
      half = z * Math.sqrt(p * (1 - p) / total + z * z / (4.0 * total * total)) / denom
      [(centre - half).round(4), [(centre + half), 1.0].min.round(4)]
    end

    def pct(value)
      value.nil? ? "n/a" : format("%.1f%%", value * 100)
    end

    def cell(r)
      "#{r[:hits]}/#{r[:total]} (#{pct(r[:rate])}, 95% CI #{pct(r[:ci95][0])} to #{pct(r[:ci95][1])})"
    end

    def corpus_digest(path)
      Digest::SHA256.file(path).hexdigest
    end

    PATH_TITLES = {
      "builtin" => "Built-in rules only",
      "packs" => "Built-in rules plus the shipped packs"
    }.freeze

    # The committed report (docs/decision-rate.md). Deterministic: no clock,
    # no host data; the corpus digest ties it to the exact corpus measured.
    def render_markdown(result, corpus_sha256:)
      out = []
      out << "# Decision rate on the external corpus"
      out << ""
      out << "*Generated by `ruby tools/decision_rate.rb --write`; checked by"
      out << "`spec/augure/decision_rate_spec.rb`. Do not edit by hand.*"
      out << ""
      out << "Augure's correct-decision rate on the documented external corpus"
      out << "(`lib/augure/ctf_corpus.json`: #{result[:corpus_entries]} entries from ROP Emporium,"
      out << "Protostar, pwnable and Phoenix). Corpus sha256 `#{corpus_sha256[0, 16]}`; sampled"
      out << "selection over seeds #{result[:seeds][0]} to #{result[:seeds][1]} (#{result[:seeds][2]} draws per entry)."
      out << ""
      out << "## Read this first"
      out << ""
      out << "- A decision is correct when it names the technique the documented"
      out << "  write-up of that target uses (the entry's `truth`)."
      out << "- The corpus is the documented set the built-in rules and priors were"
      out << "  authored from. These rates are **in-sample**: they show the shipped"
      out << "  decision layer reproduces its reference answers, and they gate"
      out << "  regressions. They are **not** an estimate of accuracy on unseen"
      out << "  binaries."
      out << "- n is small. The 95% intervals are Wilson score intervals; a 100% rate"
      out << "  on #{result[:corpus_entries]} entries still has a lower bound well under 100%."
      out << "- This measures Augure's decision only. Whether a decision can be built"
      out << "  into a working exploit is a separate measurement, outside this repository."
      out << ""
      result[:paths].each do |path, s|
        out << "## #{PATH_TITLES.fetch(path)}"
        out << ""
        out << "| Metric | Result |"
        out << "|---|---|"
        out << "| Entries decided | #{s[:decided]} of #{s[:entries]} |"
        out << "| Top-1: ranking's first is the documented technique | #{cell(s[:top1])} |"
        out << "| Top-3 | #{cell(s[:top3])} |"
        out << "| Documented technique is applicable | #{cell(s[:in_set])} |"
        out << "| Sampled selection (the bandit's draw) | #{cell(s[:selected])} |"
        out << ""
        unless s[:silent].empty?
          out << "Silent (the built-in table derives nothing, the pack layer owns the"
          out << "entry; excluded from the figures above, not counted as correct):"
          out << s[:silent].map { |n| "`#{n}`" }.join(", ") + "."
          out << ""
        end
        out << "| By suite | Entries | Top-1 | Sampled selection |"
        out << "|---|---|---|---|"
        s[:by_suite].each { |k, g| out << "| #{k} | #{g[:n]} | #{g[:top1]}/#{g[:n]} | #{cell(g[:selected])} |" }
        out << ""
        out << "| By documented technique | Entries | Top-1 | Sampled selection |"
        out << "|---|---|---|---|"
        s[:by_family].each { |k, g| out << "| `#{k}` | #{g[:n]} | #{g[:top1]}/#{g[:n]} | #{cell(g[:selected])} |" }
        out << ""
        if s[:draw_disagrees].empty?
          out << "The bandit's draw picked the documented technique on every seed for every entry."
        else
          out << "Where the draw disagrees with the ranking (two applicable techniques with"
          out << "close priors; the ranking is right, the sample is noisy):"
          out << ""
          out << "| Entry | Documented technique | Draws correct |"
          out << "|---|---|---|"
          s[:draw_disagrees].each { |d| out << "| `#{d[:entry]}` | `#{d[:truth]}` | #{d[:selected]}/#{d[:of]} |" }
        end
        out << ""
      end
      out << "## Reproduce"
      out << ""
      out << "```sh"
      out << "bundle exec ruby tools/decision_rate.rb            # this report, to stdout"
      out << "bundle exec ruby tools/decision_rate.rb --json     # the same numbers, machine-readable"
      out << "bundle exec ruby tools/decision_rate.rb --check    # fail if this file is out of date"
      out << "bundle exec exe/augure-benchmark lib/augure/ctf_corpus.json --rate"
      out << "```"
      out << ""
      out.join("\n")
    end

    # One short block for `augure-benchmark --rate`.
    def render_text(result)
      lines = ["  correct-decision rate (in-sample: the corpus the rules were authored from; see docs/decision-rate.md)"]
      result[:paths].each do |path, s|
        lines << "    #{PATH_TITLES.fetch(path)} (#{s[:decided]}/#{s[:entries]} entries decided)"
        lines << "      top-1     #{cell(s[:top1])}"
        lines << "      top-3     #{cell(s[:top3])}"
        lines << "      selected  #{cell(s[:selected])}   (bandit draw, seeds #{result[:seeds][0]}..#{result[:seeds][1]})"
      end
      lines.join("\n")
    end
  end
end
