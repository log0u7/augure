# frozen_string_literal: true

module Augure
  # Can the decision become bytes? augure decides and never builds, but
  # a technique nobody can assemble is a dead first attempt. This module
  # turns the declared build data (pack `build:` sections, the
  # consumer's own layout list) and the facts into three generic
  # signals the ranking consumes:
  #
  #   - buildable: the technique has a layout (pack or consumer) AND
  #     no declared payload property violates a build constraint;
  #   - unresolved: how many fact-resolvable refs of its best layout
  #     the facts do not supply (the tie-break, see docs/reference.md);
  #   - build_constraints: what the facts impose on ANY payload (a
  #     strcpy-family sink stops at the first NUL: nul_free).
  #
  # No technique name appears here: the policy is the same for every
  # technique, built-in or taught.
  module Buildability
    # Sinks that stop copying at the first NUL byte: a payload carrying
    # an embedded NUL is truncated before its tail reaches the stack.
    NUL_TERMINATED_SINKS = %w[strcpy strcat stpcpy sprintf].freeze

    # Declared payload properties (pack build.properties) and the
    # constraint each one violates.
    PROPERTY_VIOLATES = {"embedded_nul" => "nul_free"}.freeze

    # Ref prefixes resolved from facts at decision time. leak:, const:
    # and measured_offset are runtime or literal: never "unresolved".
    FACT_REFS = {
      "gadget" => "gadget", "plt_addr" => "plt_addr",
      "got_addr" => "got_addr", "sym" => "sym_addr"
    }.freeze

    module_function

    # @return [Hash{String => Hash}] {"nul_free" => {"because" => [...]}}
    def constraints(facts)
      sinks = Array(facts.rel("sink")).map(&:first) & NUL_TERMINATED_SINKS
      return {} if sinks.empty?

      {"nul_free" => {"because" => sinks.map { |s| %(sink("#{s}")) }}}
    end

    # The explicit constraints: list of one candidate (CONTRACT section 2
    # objects): what its pack declares, then what the facts impose,
    # de-duplicated. Fact-derived constraints are symbolic (word: nil):
    # the concrete slot words only exist at build time.
    def candidate_constraints(pack, constraints)
      declared = Array(pack&.build&.dig("constraints"))
      derived = constraints.keys.map { |kind| Constraints.normalize("kind" => kind) }
      (declared + derived).uniq
    end

    # @param buildable [Array<String>] techniques the CONSUMER can build
    #   (its own built-in layouts); pack `build:` sections are added here
    # @return [Hash{String => Hash}] per applicable technique:
    #   {buildable:, unresolved:, reason:}
    def assess(applicable, facts:, packs:, buildable:, constraints:)
      pack_builds = Array(packs).each_with_object({}) { |p, h| h[p.technique] = p.build if p.build }
      applicable.each_with_object({}) do |tech, out|
        build = pack_builds[tech]
        out[tech] =
          if build
            assess_pack_build(build, facts, constraints)
          elsif buildable.include?(tech)
            {buildable: true, unresolved: 0, reason: nil}
          else
            {buildable: false, unresolved: 0, reason: "no build layout"}
          end
      end
    end

    def assess_pack_build(build, facts, constraints)
      violated = Array(build["properties"]).filter_map do |prop|
        c = PROPERTY_VIOLATES[prop]
        c if c && constraints.key?(c)
      end
      unless violated.empty?
        because = violated.flat_map { |c| constraints[c]["because"] }
        return {buildable: false, unresolved: 0,
                reason: "build constraint #{violated.join(", ")} (#{because.join(", ")}) violated by the declared payload"}
      end

      layouts = build["variants"] ? build["variants"].map { |v| v["layout"] } : [build["layout"]]
      {buildable: true, unresolved: layouts.map { |l| unresolved_refs(l, facts) }.min, reason: nil}
    end

    # The concrete words a build layout pins through `const:<int>` refs,
    # across every variant. These are the only slot bytes known at decision
    # time (gadget:/sym:/leak: refs resolve at build time); the verifier
    # proves byte constraints (nul_free, badchars) on them.
    def concrete_slot_words(build)
      layouts = build["variants"] ? build["variants"].map { |v| v["layout"] } : [build["layout"]]
      layouts.flatten(1).flat_map do |slot|
        Array(slot[1..]).filter_map do |ref|
          next unless ref.is_a?(String)

          kind, val = ref.split(":", 2)
          Integer(val) if kind == "const" && val&.match?(/\A-?\d+\z/)
        end
      end.uniq
    end

    def unresolved_refs(layout, facts)
      layout.sum do |slot|
        slot[1..].count { |ref| ref.is_a?(String) && !resolved?(ref, facts) }
      end
    end

    def resolved?(ref, facts)
      return !Array(facts.rel("win_symbol")).empty? if ref == "win"

      kind, name = ref.split(":", 2)
      rel = FACT_REFS[kind]
      return true unless rel && name

      name = name.sub(/\+\d+\z/, "")
      Array(facts.rel(rel)).any? { |tuple| tuple[0] == name }
    end
  end
end
