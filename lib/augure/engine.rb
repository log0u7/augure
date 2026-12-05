# frozen_string_literal: true

module Augure
  # Forward-chaining evaluator over a rule table. Interprets the Rules data;
  # keeps, per derived head, the rule id and the evidence tuples that fired
  # it. Naive fixpoint: the rule set is tiny, clarity beats semi-naive here.
  class Engine
    Result = Struct.new(:derived_rels, :provenance_by_head, :confidence_by_head) do
      def derived(rel)
        derived_rels.fetch(rel, [])
      end

      def applicable
        provenance_by_head.filter_map do |head, provs|
          head[1] if head[0] == Rules::APPLICABLE && !provs.empty?
        end
      end

      # Confidence of a technique's applicability in [0, 1]: the maximum over
      # its derivations of the product of the evidence facts' confidences
      # (ProbLog-style, independence assumed along one derivation, the best
      # derivation stands). 1.0 for an unweighted fact base. A confidence,
      # never a proof.
      def confidence(technique)
        (confidence_by_head || {}).fetch([Rules::APPLICABLE, technique], 1.0)
      end

      def provenance(technique)
        provenance_by_head.fetch([Rules::APPLICABLE, technique], [])
      end
    end

    OP = {lt: :<, le: :<=, gt: :>, ge: :>=, eq: :==}.freeze

    def initialize(facts, rules: nil)
      @facts = facts
      @rules = rules || Rules.all
    end

    def run
      rels = seeded_relations

      loop do
        fired = false
        @rules.each do |rule|
          head_key = [rule.head[0], rule.head[1..]]
          evidence = satisfy(rule.conditions, rels)
          next if evidence.empty?

          # sibling rules sharing a head ALL contribute: the provenance
          # carries every reason that fired, each attributed to its own
          # rule (the docs promise "which reason fired" - all of them).
          known = rels[head_key] || []
          fresh = evidence.reject { |combo| known.any? { |(c, _)| c == combo } }
          next if fresh.empty?

          rels[head_key] = known + fresh.map { |combo| [combo, rule] }
          fired = true
        end
        break unless fired
      end

      build_result(rels)
    end

    private

    # key: [rel_name, tuple]; value: [[combo, rule], ...] - every firing
    # (dedup by combo) with its own rule attribution. Input facts carry
    # an empty evidence; defaults are seeded as inputs.
    def seeded_relations
      rels = {}
      @facts.each { |(name, tuple)| rels[[name, tuple]] = [] }
      Rules::DEFAULTS.each do |name, default|
        rels[[name, [default]]] ||= [] if @facts.rel(name).nil?
      end
      rels
    end

    def tuples_for(rels, rel)
      rels.filter_map { |(r, t), _| t if r == rel }
    end

    # Returns combos of evidence items ([rel, atom, ...] pairs) when
    # satisfiable, [] else. A negated condition contributes an empty item.
    def satisfy(conditions, rels)
      combos = [[]]
      conditions.each do |cond|
        hits = match_condition(cond, rels)
        return [] if hits.empty?

        combos = combos.flat_map { |c| hits.map { |h| c + [h] } }
      end
      combos
    end

    def match_condition(cond, rels)
      case cond[0]
      when :fact
        tuples_for(rels, cond[1])
          .select { |t| t == [cond[2]] }
          .map { |t| [cond[1], t[0]] }
      when :corroborated
        # A suggested-only fact cannot satisfy a routing precondition
        # alone: if the fact is measured it stands by itself, otherwise
        # one of the corroborating facts (the `with:` list) must be
        # present AND measured in the fact store.
        rel = cond[1]
        val = cond[2]
        corroborations = cond[3]
        primary = tuples_for(rels, rel).select { |t| t == [val] }
        if primary.any? { |t| @facts.measured?(rel, *t) }
          primary.map { |t| [rel, *t] }
        else
          corroborated = corroborations.any? do |(c_rel, c_val)|
            tuples_for(rels, c_rel).any? { |t| t == [c_val] && @facts.measured?(c_rel, *t) }
          end
          corroborated ? primary.map { |t| [rel, *t] } : []
        end
      when :not_fact
        present = tuples_for(rels, cond[1]).any? { |t| t == [cond[2]] }
        present ? [] : [[]]
      when :match
        pattern = /#{cond[3]}/
        tuples_for(rels, cond[1])
          .select { |t| t[cond[2]].is_a?(String) && t[cond[2]] =~ pattern }
          .map { |t| [cond[1], *t] }
      when :cmp
        tuples_for(rels, cond[1])
          .select { |t| t[0].is_a?(Integer) && t[0].public_send(OP.fetch(cond[2].to_sym), cond[3]) }
          .map { |t| [cond[1], *t] }
      else
        raise EngineError, "unknown condition #{cond[0].inspect}"
      end
    end

    def build_result(rels)
      derived = {}
      provs = {}
      rels.each do |(r, t), firings|
        # Pure input facts (empty evidence) never surface as derived outputs.
        next if firings.empty?

        (derived[r] ||= []) << t
        key = [r, t[0]]
        entries = provs[key] ||= []
        firings.each do |(combo, rule)|
          evidence = combo.reject(&:empty?)
          # P2 provenance: the fact-source class (measured vs suggested)
          # of every evidence fact, so the audit trail can tell a
          # profiler-backed precondition from an LLM-suggested one.
          evidence_sources = evidence.flat_map { |item| @facts.source_of(*item).map(&:to_s) }.uniq
          entries << {rule: rule.id, origin: rule.origin, evidence: evidence, evidence_sources: evidence_sources}
        end
      end
      Result.new(derived, provs, confidences_for(rels))
    end

    # Weighted propagation. Skipped entirely for an unweighted fact base, so
    # the default path allocates and computes nothing new (weight 1.0 is the
    # multiplicative identity either way).
    def confidences_for(rels)
      return {} unless @facts.weighted?

      rels.each_with_object({}) do |((r, t), firings), memo|
        memo[[r, t[0]]] = head_confidence(rels, [r, t], []) unless firings.empty?
      end
    end

    def head_confidence(rels, key, stack)
      firings = rels[key] || []
      return @facts.confidence_of(key[0], *key[1]) if firings.empty? # an input fact
      return 0.0 if stack.include?(key) # cyclic support adds nothing

      stack += [key]
      firings.map do |(combo, _rule)|
        combo.reject(&:empty?).reduce(1.0) do |acc, item|
          acc * head_confidence(rels, [item[0], item[1..]], stack)
        end
      end.max.clamp(0.0, 1.0)
    end
  end
end
