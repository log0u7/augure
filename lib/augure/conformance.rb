# frozen_string_literal: true

module Augure
  # The second, independent derivation of Augure's honesty claims.
  #
  # Augure::Constraints / Buildability / Pipeline answer "is this
  # precondition feasible, can this technique be built, which comes
  # first". Conformance re-derives the same answers a DIFFERENT way, from
  # the contract (docs/reference.md, CONTRACT-constraints.md) and not by
  # calling the code under test, then reports every disagreement. If the
  # two derivations agree on a shape, the verdict is not an artifact of
  # one implementation; if they diverge, the report names the subject.
  #
  # What is independent (and how):
  #   - byte and arithmetic verdicts: the registry uses shifts and masks
  #     (Verifier.word_bytes); the reference serializes the word with
  #     Array#pack and compares Integer#modulo / Rational bounds.
  #   - the solver-verdict -> honest-status mapping: the registry uses a
  #     case expression; the reference is a declarative LABEL_TABLE
  #     (verdict x concreteness), the shape of a Datalog fact table.
  #   - class vs buildable ranking: the registry sorts through the Bandit
  #     (Float means) with Buildability's helpers; the reference sorts
  #     exact Rational prior means and re-derives embedded_nul from the
  #     layout words with pack, and ref resolution from a table.
  #
  # What is NOT covered: the rule engine's applicable set is taken as
  # input (it is the corpus' contract, not re-derived here), and a real
  # solver (z3) is never run - solver verdicts are modelled as inputs to
  # the label table. A run that needs z3 is a separate, consumer job.
  module Conformance
    Report = Struct.new(:checked, :mismatches, :reference) do
      def ok? = mismatches.empty?
    end

    # The field each constraint kind is ABOUT: nil there makes it symbolic.
    SYMBOLIC_FIELD = {
      "nul_free" => "word", "badchars" => "word", "alignment" => "addr",
      "width_fit" => "value", "length_fit" => "length", "offset_arith" => nil
    }.freeze

    # [solver verdict, value concreteness] => [status, feasible]. A solver
    # `sat` is decisive only about a concrete value; `unsat` refutes even
    # a symbolic one; anything else (timeout, garbage) is unknown.
    LABEL_TABLE = {
      [:sat, :concrete] => [:proven, true],
      [:sat, :symbolic] => [:unknown, nil],
      [:unsat, :concrete] => [:refuted, false],
      [:unsat, :symbolic] => [:refuted, false],
      [:other, :concrete] => [:unknown, nil],
      [:other, :symbolic] => [:unknown, nil]
    }.freeze

    VERDICTS = %i[sat unsat timeout garbage].freeze

    FACT_REF_RELATION = {"gadget" => "gadget", "plt_addr" => "plt_addr", "got_addr" => "got_addr", "sym" => "sym_addr"}.freeze
    NUL_SINKS = %w[strcpy strcat stpcpy sprintf].freeze
    TWO64 = 1 << 64

    module_function

    # --- constraints: arithmetic-only honesty labels ---------------------

    # @param shapes [Array<Hash>] raw constraint hashes
    def constraints(shapes)
      mismatches = []
      shapes.each do |shape|
        expected = reference_check(shape)
        actual = Constraints.check(shape)
        mismatches << mismatch("#{expected[:kind]}#{shape.inspect}", expected, actual) unless expected == actual
      end
      Report.new(shapes.size, mismatches, nil)
    end

    # The reference verdict of the solver-free path: {kind:, status:, feasible:}.
    def reference_check(shape)
      c = stringify(shape)
      verdict = reference_verdict(c)
      {kind: c["kind"], status: verdict.nil? ? :unknown : :"arithmetic-only", feasible: verdict}
    end

    # --- constraints: solver verdict -> honest status --------------------

    def solver_labels(shapes)
      mismatches = []
      checked = 0
      shapes.each do |shape|
        VERDICTS.each do |verdict|
          checked += 1
          expected = reference_label(shape, verdict)
          actual = Constraints.label(shape, verdict)
          mismatches << mismatch("label(#{shape.inspect}, #{verdict})", expected, actual) unless expected == actual
        end
      end
      Report.new(checked, mismatches, nil)
    end

    def reference_label(shape, verdict)
      c = stringify(shape)
      field = SYMBOLIC_FIELD.fetch(c["kind"])
      concreteness = (field && c[field].nil?) ? :symbolic : :concrete
      decisive = %i[sat unsat].include?(verdict) ? verdict : :other
      key = [decisive, concreteness]
      status, feasible = LABEL_TABLE.fetch(key)
      {kind: c["kind"], status: status, feasible: feasible}
    end

    # --- decision: class vs buildable ------------------------------------

    # Run the pipeline and cross-check the decision it returns.
    def buildability(facts:, packs: nil, buildable: nil, priors: nil)
      parsed = facts.is_a?(String) ? Facts.parse(facts) : facts
      decision = Pipeline.analyze(facts: parsed, packs: packs, priors: priors, buildable: buildable, plan: false)
      compare_decision(decision, facts: parsed, packs: packs, buildable: buildable, priors: priors)
    end

    # Cross-check an existing decision (possibly tampered with, in a spec)
    # against the independent reference.
    def compare_decision(decision, facts:, packs: nil, buildable: nil, priors: nil)
      facts = Facts.parse(facts) if facts.is_a?(String)
      table = PackLoader.priors_with(packs, priors || Pipeline.default_priors)
      applicable = decision[:applicable]
      ref = reference_decision(applicable, facts, Array(packs), Array(buildable).map(&:to_s), table)
      mismatches = []
      checked = 0
      expect_equal = lambda do |subject, expected, actual|
        checked += 1
        mismatches << mismatch(subject, expected, actual) unless expected == actual
      end

      expect_equal.call("class_ranking", ref[:class_ranking], decision[:class_ranking])
      expect_equal.call("buildable_ranking", ref[:buildable_ranking], decision[:buildable_ranking])
      expect_equal.call("build_constraints", ref[:build_constraints], decision[:build_constraints] || {})
      applicable.each do |tech|
        expect_equal.call("verified.#{tech}.payload_fits", ref[:payload_fits],
          decision.dig(:verified, tech, :checks, "payload_fits"))
        actual_nul = decision.dig(:verified, tech, :checks, "nul_free")
        expect_equal.call("verified.#{tech}.nul_free", ref[:nul_free_results][tech], actual_nul)
        expected_status = ref[:nul_free_results][tech]&.fetch(:feasible) == false || ref[:payload_fits][:feasible] == false
        expect_equal.call("verified.#{tech}.status", expected_status ? :unsat : :sat,
          decision.dig(:verified, tech, :status))
      end
      Report.new(checked, mismatches, ref.merge(nul_free_checks: ref[:nul_free_results].transform_values { |r| r&.fetch(:status) }))
    end

    # The independent derivation of the whole decision shape.
    def reference_decision(applicable, facts, packs, consumer_buildable, priors)
      sinks = Array(facts.rel("sink")).map(&:first) & NUL_SINKS
      nul_constrained = !sinks.empty?
      pack_by_tech = packs.to_h { |p| [p.technique, p] }

      mean = lambda do |tech|
        a, b = priors.fetch(tech, [1, 1])
        a.to_r / (a.to_r + b.to_r)
      end
      class_ranking = applicable.sort_by { |t| [-mean.call(t), t] }

      assessed = applicable.to_h do |tech|
        build = pack_by_tech[tech]&.build
        if build
          variants = reference_variants(build)
          if nul_constrained && variants.values.all? { |v| v[:embedded_nul] }
            [tech, {buildable: false, unresolved: 0}]
          else
            [tech, {buildable: true, unresolved: variants.values.map { |v| unresolved(v[:layout], facts) }.min}]
          end
        else
          [tech, {buildable: consumer_buildable.include?(tech), unresolved: 0}]
        end
      end
      buildable_ranking = applicable
        .select { |t| assessed[t][:buildable] }
        .sort_by { |t| [-mean.call(t), assessed[t][:unresolved], t] }

      {
        class_ranking: class_ranking,
        buildable_ranking: buildable_ranking,
        build_constraints: nul_constrained ? {"nul_free" => {"because" => sinks.map { |s| %(sink("#{s}")) }}} : {},
        payload_fits: reference_check({kind: "length_fit", length: 40, buffer: 256}),
        nul_free_results: applicable.to_h { |t| [t, reference_nul_result(pack_by_tech[t]&.build, nul_constrained)] }
      }
    end

    # Per variant: its layout and whether it carries a NUL byte. Concrete
    # words decide; with none, the pack's declaration is the only evidence.
    def reference_variants(build)
      layouts = build["variants"] ? build["variants"].to_h { |v| [v["name"], v["layout"]] } : {"default" => build["layout"]}
      declared_nul = Array(build["properties"]).include?("embedded_nul")
      layouts.transform_values do |layout|
        words = const_words(layout)
        {layout: layout, words: words,
         embedded_nul: words.empty? ? declared_nul : words.any? { |w| word_bytes(w, 8).include?(0) }}
      end
    end

    # The verified nul_free check a decision must carry (nil when absent).
    def reference_nul_result(build, nul_constrained)
      return nil unless nul_constrained && build

      variants = reference_variants(build)
      return nil unless variants.values.any? { |v| v[:embedded_nul] }

      per_variant = variants.values.filter_map do |v|
        words = if v[:words].empty?
          v[:embedded_nul] ? [0] : []
        else
          v[:words]
        end
        next if words.empty?

        verdicts = words.map { |w| reference_check({kind: "nul_free", word: w, width: 8}) }
        verdicts.find { |r| r[:feasible] == false } || verdicts.find { |r| r[:feasible].nil? } || verdicts.first
      end
      per_variant.find { |r| r[:feasible] == true } || per_variant.find { |r| r[:feasible] == false } || per_variant.first
    end

    def unresolved(layout, facts)
      layout.sum do |slot|
        slot.drop(1).count { |ref| ref.is_a?(String) && !ref_resolved?(ref, facts) }
      end
    end

    def ref_resolved?(ref, facts)
      return !Array(facts.rel("win_symbol")).empty? if ref == "win"

      kind, name = ref.split(":", 2)
      relation = FACT_REF_RELATION[kind]
      return true if relation.nil? || name.nil?

      bare = name.sub(/\+\d+\z/, "")
      Array(facts.rel(relation)).any? { |t| t.first == bare }
    end

    # --- byte / arithmetic reference -------------------------------------

    def const_words(layout)
      layout.flat_map do |slot|
        slot.drop(1).filter_map do |ref|
          next unless ref.is_a?(String) && (m = ref.match(/\Aconst:(-?\d+)\z/))

          m[1].to_i
        end
      end.uniq
    end

    # Low +width+ bytes of a word, via a 64-bit little-endian pack.
    def word_bytes(word, width)
      [word.modulo(TWO64)].pack("Q<").bytes.first(width)
    end

    def reference_verdict(c)
      case c["kind"]
      when "nul_free"
        c["word"] && !word_bytes(c["word"], c.fetch("width", 8)).include?(0)
      when "badchars"
        c["word"] && (word_bytes(c["word"], c.fetch("width", 8)) & Array(c["bytes"]).map { |b| b & 0xff }).empty?
      when "alignment"
        c["addr"] && c["addr"].modulo(c["modulus"]) == 0
      when "width_fit"
        c["value"] && (c["bytes"] >= 8 || (0...(256**c["bytes"])).cover?(c["value"]))
      when "offset_arith"
        c["base_align"].nil? || (c["target"] - c.fetch("k", 0)).modulo(TWO64).modulo(c["base_align"]) == 0
      when "length_fit"
        c["length"] && c["length"] <= c["buffer"]
      else
        raise Error, "conformance: unknown constraint kind #{c["kind"].inspect}"
      end
    end

    def stringify(shape)
      shape.transform_keys(&:to_s)
    end

    def mismatch(subject, expected, actual)
      {subject: subject, expected: expected, actual: actual}
    end
  end
end
