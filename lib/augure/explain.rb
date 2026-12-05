# frozen_string_literal: true

module Augure
  # The end-to-end audit chain of a decision, stopping at the plan:
  #
  #   fact (+ provenance) -> rule (+ its source:) -> prior (+ its
  #   provenance) -> ranking / plan position
  #
  # It is built from data the decision already holds (the engine's
  # per-firing evidence, the rule table, the effective priors and their
  # declared provenance), never recomputed, so it cannot disagree with
  # the decision. The recipe -> result tail is the consumer's runtime
  # (out of scope here). docs/explanation-explain-chain.md.
  module Explain
    module_function

    # Provenance labels of a fact, from what the store actually records:
    #   measured   read from a profiler / harvest / consumer fact base
    #   suggested  entered through the weaker suggested class (LLM etc.)
    #   default    a closed-world default (Rules::DEFAULTS), no fact stated
    #   derived    the head of another rule (an intermediate conclusion)
    # A fact carrying both measured and suggested lines lists both.
    def fact_node(facts, item)
      rel, *args = item
      sources = facts.source_of(rel, *args).map(&:to_s)
      sources = [fact_class(facts, rel, args)] if sources.empty?
      {fact: item, provenance: sources}
    end

    def fact_class(facts, rel, args)
      stated = facts.rel(rel)
      return "default" if stated.nil? && Rules::DEFAULTS[rel] && args == [Rules::DEFAULTS[rel]]

      "derived"
    end

    # @param rules [Array<Rules::Rule>] the rule table the engine ran
    def chain(provenance:, facts:, rules:, priors:, packs:, ranking:, class_ranking:, buildable_ranking:,
      selected:, plan:, consumer_priors: nil)
      by_id = rules.to_h { |r| [[r.id, r.origin], r] }
      pack_by_tech = Array(packs).to_h { |p| [p.technique, p] }
      provenance.to_h do |tech, firings|
        [tech, {
          rules: firings.map { |f| rule_node(f, by_id, facts) },
          prior: prior_node(tech, priors, pack_by_tech[tech], consumer_priors),
          ranking: {
            rank: ranking.index(tech)&.succ,
            class_rank: class_ranking.index(tech)&.succ,
            buildable_rank: buildable_ranking.index(tech)&.succ,
            selected: selected == tech,
            plan_step: plan.index(tech)&.succ
          }
        }]
      end
    end

    def rule_node(firing, by_id, facts)
      rule = by_id[[firing[:rule], firing[:origin]]]
      {rule: firing[:rule], origin: firing[:origin], source: rule&.source,
       facts: firing[:evidence].map { |item| fact_node(facts, item) }}
    end

    # The prior value and where it comes from. Precedence mirrors
    # PackLoader.priors_with: a consumer-supplied value wins, then the
    # shipped table, then the pack's authored prior.
    def prior_node(tech, priors, pack, consumer_priors)
      alpha, beta = priors[tech]
      return {alpha: nil, beta: nil, mean: nil, provenance: nil} if alpha.nil?

      {alpha: alpha, beta: beta, mean: alpha.to_f / (alpha + beta),
       provenance: prior_provenance(tech, pack, consumer_priors)}
    end

    def prior_provenance(tech, pack, consumer_priors)
      return {"kind" => "consumer", "rationale" => "supplied by the caller through priors:"} if consumer_priors&.key?(tech)

      Augure.prior_provenance(tech) ||
        (pack && !Pipeline.default_priors.key?(tech) && pack.priors_provenance)
    end
  end
end
