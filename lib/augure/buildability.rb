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
      variants = variant_properties(build)
      violated = PROPERTY_VIOLATES.values.uniq.select do |c|
        constraints.key?(c) && variants.values.all? { |props| props.any? { |prop| PROPERTY_VIOLATES[prop] == c } }
      end
      unless violated.empty?
        because = violated.flat_map { |c| constraints[c]["because"] }
        return {buildable: false, unresolved: 0,
                reason: "build constraint #{violated.join(", ")} (#{because.join(", ")}) violated by the declared payload"}
      end

      layouts = variant_layouts(build).values
      {buildable: true, unresolved: layouts.map { |l| unresolved_refs(l, facts) }.min, reason: nil}
    end

    # The layouts of a build, keyed by variant name; a single-layout
    # build is the one variant "default".
    def variant_layouts(build)
      if build["variants"]
        build["variants"].to_h { |v| [v["name"], v["layout"]] }
      else
        {"default" => build["layout"]}
      end
    end

    # Per variant, the nul_free constraints for the slots that actually
    # carry a 0x00 byte, derived from the concrete `const:<int>` words of
    # THAT variant's layout (CONTRACT-constraints.md section 2). A NUL-free
    # variant maps to []. Slot labels are "<slot-type>[<index>]".
    #
    # @return [Hash{String => Array<Hash>}] variant name => constraints
    def nul_bearing_constraints(build)
      variant_layouts(build).transform_values do |layout|
        layout.each_with_index.flat_map do |slot, i|
          slot_words(slot).filter_map do |word|
            next if Verifier.nul_free?(word: word, width: 8)

            Constraints.normalize("kind" => "nul_free", "slot" => "#{slot[0]}[#{i}]", "word" => word, "width" => 8)
          end
        end
      end
    end

    # Per variant, the payload properties that hold. The layout-derived
    # `embedded_nul` is authoritative for a variant that pins concrete
    # words (finer-grained than the build-wide declaration); a variant
    # with NO concrete word has nothing to derive from, so the pack's
    # declared properties are the only evidence and still apply to it.
    # A declared property other than embedded_nul applies to every variant.
    def variant_properties(build)
      declared = Array(build["properties"])
      nul = nul_bearing_constraints(build)
      variant_layouts(build).to_h do |name, layout|
        props = declared - ["embedded_nul"]
        concrete = layout.any? { |slot| !slot_words(slot).empty? }
        bearing = concrete ? !nul[name].empty? : declared.include?("embedded_nul")
        [name, bearing ? props + ["embedded_nul"] : props]
      end
    end

    # The concrete words a build layout pins through `const:<int>` refs,
    # across every variant (or one named +variant+). These are the only
    # slot bytes known at decision time (gadget:/sym:/leak: refs resolve at
    # build time); the verifier proves byte constraints (nul_free,
    # badchars) on them.
    def concrete_slot_words(build, variant: nil)
      layouts = variant_layouts(build)
      layouts = layouts.slice(variant) if variant
      layouts.values.flatten(1).flat_map { |slot| slot_words(slot) }.uniq
    end

    # The concrete integer words of one layout slot (its const:<int> refs).
    def slot_words(slot)
      Array(slot[1..]).filter_map do |ref|
        next unless ref.is_a?(String)

        kind, val = ref.split(":", 2)
        Integer(val) if kind == "const" && val&.match?(/\A-?\d+\z/)
      end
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
