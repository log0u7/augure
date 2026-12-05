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
      suggest_cap: nil, buildable: nil, solver: nil)
      facts = Facts.parse(facts) if facts.is_a?(String)
      suggest_stats = nil
      if suggest
        suggest_stats = suggest_cap ? facts.merge_suggested(suggest, cap: suggest_cap) : facts.merge_suggested(suggest)
      end
      engine_rules = packs ? Rules.all + packs.flat_map(&:rules) : Rules.all
      effective_priors = PackLoader.priors_with(packs, priors || default_priors)
      engine_result = Engine.new(facts, rules: engine_rules).run
      applicable = engine_result.applicable
      # Per-technique confidence (docs/reference.md, "Weighted facts"). Empty
      # for an unweighted fact base, in which case every consumer below sees
      # the identity weight 1.0 and behaves exactly as before.
      confidence = applicable.to_h { |t| [t, engine_result.confidence(t)] }.select { |_, c| c < 1.0 }

      solver = SmtProcess.find_solver if solver == :auto
      constraints = Buildability.constraints(facts)
      verified = verify(applicable, facts: facts, buffer_size: buffer_size, packs: packs,
        constraints: constraints, solver: solver)

      # The seed drives the WHOLE draw, selection included: a decision
      # replayed with the same seed must select the same technique.
      bandit = selector(priors: effective_priors, rng: seed ? Random.new(seed) : nil)
      # The assessment always runs: without a consumer list only pack
      # layouts count as buildable, which is what buildable_ranking reports.
      assessment = Buildability.assess(applicable, facts: facts, packs: packs,
        buildable: Array(buildable).map(&:to_s), constraints: constraints)
      build = buildable && assessment
      ranking = rank(applicable, bandit, build, confidence)
      candidates = verified.select { |_, v| v[:status] == :sat }.keys
      candidates = applicable if candidates.empty?
      if build
        buildable_candidates = candidates.select { |t| build[t][:buildable] }
        candidates = buildable_candidates unless buildable_candidates.empty?
      end
      selected = bandit.select(candidates, confidence: confidence)
      plan = plan ? plan_for(applicable, seed: seed, packs: packs, confidence: confidence) : []
      buildable_ranking = rank(applicable, bandit, assessment, confidence).select { |t| assessment[t][:buildable] }
      class_ranking = rank(applicable, bandit, nil, confidence)

      decision = {
        applicable: applicable,
        verified: verified,
        ranking: ranking,
        selected: selected,
        plan: plan,
        explain: {provenance: explain_provenance(engine_result)}
      }
      # additive: the full fact -> rule -> prior -> ranking/plan chain
      decision[:explain][:chain] = Explain.chain(
        provenance: decision[:explain][:provenance], facts: facts, rules: engine_rules,
        priors: effective_priors, packs: packs, ranking: ranking, class_ranking: class_ranking,
        buildable_ranking: buildable_ranking, selected: selected, plan: plan, consumer_priors: priors
      )
      # additive, present only when some applicable technique rests on a
      # weighted fact: {technique => confidence in [0, 1)}. A confidence,
      # never a proof; absent for an unweighted fact base.
      decision[:confidence] = confidence unless confidence.empty?
      decision[:suggest] = suggest_stats if suggest_stats
      decision[:build_constraints] = constraints unless constraints.empty?
      decision[:candidates] = candidates_for(ranking, packs, constraints)
      # Two official rankings. class_ranking: which technique CLASS applies
      # (prior mean, independent of whether a payload can be built; what the
      # external corpus measures). buildable_ranking: the same order
      # restricted to techniques with a usable layout and no violated
      # constraint, buildable-order ties broken as in the ranking policy.
      decision[:class_ranking] = class_ranking
      decision[:buildable_ranking] = buildable_ranking
      decision[:buildability] = build if build
      decision
    end

    # decision@2: one entry per applicable technique, in ranking order,
    # each with its explicit constraints: list (CONTRACT-constraints.md).
    def candidates_for(ranking, packs, constraints)
      pack_by_tech = Array(packs).each_with_object({}) { |p, h| h[p.technique] = p }
      ranking.map do |tech|
        {technique: tech, constraints: Buildability.candidate_constraints(pack_by_tech[tech], constraints)}
      end
    end

    # The ranking policy (deterministic, docs/reference.md): with build
    # information, buildable techniques first; then the prior mean;
    # ties broken by fewer unresolved layout refs, then by name.
    def rank(applicable, bandit, build, confidence = {})
      applicable.sort_by do |t|
        b = build && build[t]
        [(b && !b[:buildable]) ? 1 : 0, -bandit.weighted_mean(t, confidence.fetch(t, 1.0)), b ? b[:unresolved] : 0, t]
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

    # The check registry (docs/adr/0004, docs/reference.md "Constraint
    # language"). Every applicable technique gets its declared numerical
    # and byte preconditions compiled to SMT-LIB and, when a +solver+ is
    # supplied, proven or refuted; otherwise the Ruby fast path decides it
    # and the status is marked :"arithmetic-only". Nothing is reported
    # :proven without a solver returning a verdict.
    #
    # checks is a hash of check-name => {kind:, status:, feasible:}. The
    # technique's top-level :status stays :sat/:unsat (the bandit candidate
    # gate): :unsat exactly when a check REFUTES feasibility; :unknown and
    # :"arithmetic-only" feasible checks never block candidacy, and an
    # :unknown is never silently treated as satisfied.
    def verify(applicable, facts:, buffer_size:, packs: nil, constraints: {}, solver: nil)
      pack_by_tech = Array(packs).each_with_object({}) { |p, h| h[p.technique] = p }
      applicable.each_with_object({}) do |tech, out|
        checks = {}
        checks["payload_fits"] =
          Constraints.check({kind: "length_fit", length: 40, buffer: buffer_size}, solver: solver)

        nul = nul_free_check(pack_by_tech[tech], constraints, solver)
        checks["nul_free"] = nul if nul

        feasibility = checks.values.map { |c| c[:feasible] }
        out[tech] = {status: feasibility.include?(false) ? :unsat : :sat, checks: checks}
      end
    end

    # Backs the nul_free flip (Buildability) with a real QF_BV certificate,
    # per VARIANT. The layout derives which slots carry a NUL byte
    # (Buildability.variant_properties); each variant is checked on its
    # concrete slot words (or, for a variant with none whose NUL comes
    # from the pack's declaration, on the NUL witness the declaration
    # asserts). A technique survives when SOME variant is NUL-free (the
    # builder takes the first that fits), so the best variant's verdict is
    # reported; within a variant the worst word wins. :refuted under a
    # solver, :"arithmetic-only" false without one - never a silent claim.
    def nul_free_check(pack, constraints, solver)
      return nil unless constraints.key?("nul_free") && pack&.build

      build = pack.build
      props = Buildability.variant_properties(build)
      return nil unless props.values.any? { |p| p.include?("embedded_nul") }

      per_variant = Buildability.variant_layouts(build).keys.map do |name|
        words = Buildability.concrete_slot_words(build, variant: name)
        words = [0] if words.empty? && props[name].include?("embedded_nul")
        variant_nul_result(words, solver)
      end.compact
      per_variant.find { |r| r[:feasible] == true } ||
        per_variant.find { |r| r[:feasible] == false } || per_variant.first
    end

    def variant_nul_result(words, solver)
      results = words.map { |w| Constraints.check({kind: "nul_free", word: w, width: 8}, solver: solver) }
      return nil if results.empty?

      # a variant survives only if EVERY word is NUL-free; the worst verdict wins
      results.find { |r| r[:feasible] == false } ||
        results.find { |r| r[:feasible].nil? } || results.first
    end

    def plan_for(applicable, seed: nil, packs: nil, confidence: {})
      return [] if applicable.empty?

      model = packs ? Mcts.merged_model(packs) : Mcts::STAGE_MODEL
      _first, path = Mcts.plan(applicable, iterations: 2000, seed: seed || 42, model: model, confidence: confidence)
      path
    end
  end
end
