# frozen_string_literal: true

module Augure
  # The pipeline facade: facts -> engine -> bandit -> MCTS -> decision.
  # Augure decides; it never executes. The returned hash is the audit
  # payload: applicable, verified, selected, plan and the per-technique
  # rule provenance.
  module Pipeline
    module_function

    # Decide on a fact base and return the auditable decision.
    #
    # @param facts [String, Facts] raw fact text or a parsed fact base
    # @param seed [Integer, nil] seed for deterministic bandit/MCTS draws
    # @param priors [Hash{String => [Numeric, Numeric]}, nil] prior table
    #   overriding the AG+EXTENDED+KB defaults (see Priors.from_trail
    #   usage in lictor for the closed loop)
    # @param buffer_size [Integer] stack budget for payload-fit checks
    # @return [Hash] the decision:
    #   {applicable:, verified:, ranking:, selected:, plan:, explain:}
    #   The --json payload is the same hash stamped with
    #   "schema": "augure/decision@1" (stable contract).
    # The verify layer is the ARITHMETIC feasibility check
    # (Verifier.payload_fits). The SMT path is a separate, tested seam
    # (Verifier.payload_fits_smtlib + SmtProcess) wired by consumers who
    # need it - the pipeline does not run a solver behind the scenes.
    # plan: false skips the MCTS search (the corpus guard needs only the
    # deterministic applicable + prior-mean ranking; MCTS is the costly part).
    # buildable: the techniques the CONSUMER can assemble (its built-in
    # layouts; pack build: sections are added automatically). When given,
    # the ranking is partitioned - every buildable technique ranks above
    # every non-buildable one - and the Thompson draw selects among the
    # buildable candidates when there is one (docs/reference.md, "Ranking
    # policy"). nil keeps the pure prior-mean ranking (the corpus contract).
    def analyze(facts:, seed: nil, priors: nil, buffer_size: 256, packs: nil, plan: true, suggest: nil,
      suggest_cap: nil, buildable: nil)
      facts = Facts.parse(facts) if facts.is_a?(String)
      suggest_stats = nil
      if suggest
        suggest_stats = suggest_cap ? facts.merge_suggested(suggest, cap: suggest_cap) : facts.merge_suggested(suggest)
      end
      engine_rules = packs ? Rules.all + packs.flat_map(&:rules) : Rules.all
      effective_priors = PackLoader.priors_with(packs, priors || default_priors)
      engine_result = Engine.new(facts, rules: engine_rules).run
      applicable = engine_result.applicable

      verified = verify(applicable, facts: facts, buffer_size: buffer_size)

      # The seed drives the WHOLE draw, selection included: a decision
      # replayed with the same seed must select the same technique.
      bandit = selector(priors: effective_priors, rng: seed ? Random.new(seed) : nil)
      constraints = Buildability.constraints(facts)
      build = buildable && Buildability.assess(applicable, facts: facts, packs: packs,
        buildable: buildable.map(&:to_s), constraints: constraints)
      ranking = rank(applicable, bandit, build)
      candidates = verified.select { |_, v| v[:status] == :sat }.keys
      candidates = applicable if candidates.empty?
      if build
        buildable_candidates = candidates.select { |t| build[t][:buildable] }
        candidates = buildable_candidates unless buildable_candidates.empty?
      end
      selected = bandit.select(candidates)
      plan = plan ? plan_for(applicable, seed: seed, packs: packs) : []

      decision = {
        applicable: applicable,
        verified: verified,
        ranking: ranking,
        selected: selected,
        plan: plan,
        explain: {provenance: explain_provenance(engine_result)}
      }
      decision[:suggest] = suggest_stats if suggest_stats
      decision[:build_constraints] = constraints unless constraints.empty?
      if build
        decision[:buildability] = build
        # the technique-class answer, before buildability reorders it:
        # what the external corpus measures (truth = technique class)
        decision[:class_ranking] = rank(applicable, bandit, nil)
      end
      decision
    end

    # The ranking policy (deterministic, docs/reference.md): with build
    # information, buildable techniques first; then the prior mean;
    # ties broken by fewer unresolved layout refs, then by name.
    def rank(applicable, bandit, build)
      applicable.sort_by do |t|
        b = build && build[t]
        [(b && !b[:buildable]) ? 1 : 0, -bandit.mean(t), b ? b[:unresolved] : 0, t]
      end
    end

    # The explain payload: per applicable technique, the rules that
    # fired it with their evidence (the audit contract).
    def explain_provenance(engine_result)
      heads = engine_result.provenance_by_head.select { |head, _| head[0] == Rules::APPLICABLE }
      heads.transform_keys { |head| head[1] }.transform_values do |provs|
        provs.map do |p|
          {rule: p[:rule], evidence: p[:evidence], origin: p[:origin], evidence_sources: p[:evidence_sources]}
        end
      end
    end

    # The selector every consumer shares: AG inversions + KB-informed priors.
    def selector(priors: nil, rng: nil)
      Bandit.new(priors: priors || default_priors, rng: rng || Random.new)
    end

    def default_priors
      @default_priors ||= begin
        # Disjoint by design: EXTENDED_PRIORS covers techniques the AG
        # simulation never scored.
        merged = AG_PRIORS.merge(EXTENDED_PRIORS)
        KnowledgeBase.priors.each do |tech, (a, b)|
          merged[tech] = if merged[tech]
            [merged[tech][0] + a, merged[tech][1] + b]
          else
            [a, b]
          end
        end
        merged
      end
    end

    def verify(applicable, facts:, buffer_size:)
      # Arithmetic feasibility only. The SMT seam (payload_fits_smtlib +
      # SmtProcess) is available to consumers; the pipeline does not
      # claim to run a solver.
      applicable.each_with_object({}) do |tech, out|
        checks = {}
        checks[:payload_fits] = Verifier.payload_fits(buffer_size: buffer_size, payload_min: 40)
        out[tech] = {status: (checks.values.all? { |s| s == :sat }) ? :sat : :unsat, checks: checks}
      end
    end

    def plan_for(applicable, seed: nil, packs: nil)
      return [] if applicable.empty?

      model = packs ? Mcts.merged_model(packs) : Mcts::STAGE_MODEL
      _first, path = Mcts.plan(applicable, iterations: 2000, seed: seed || 42, model: model)
      path
    end
  end
end
