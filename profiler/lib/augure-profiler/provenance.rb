# frozen_string_literal: true

require "augure"

module AugureProfiler
  # Provenance for emitted facts. Every fact carries WHERE its evidence
  # came from, so a decision can be audited against what the binary
  # actually showed:
  #
  #   :static     - read off the ELF by metasm (checksec, gadgets, the
  #                 frame read). No process ran.
  #   :observed   - seen at runtime under the debugger (a watchpoint
  #                 fired, the loader mapped a region, the sink consumed
  #                 N bytes). A live run showed it.
  #   :sanitizer  - a compiler sanitizer (ASan/UBSan) report named the
  #                 fault on a build the caller supplied. A tool
  #                 observation, kept distinct from the debugger's.
  #   :suggested  - supplied by an external source (the operator, an
  #                 LLM). A claim, not a measurement.
  #
  # Corroboration: a fact that is BOTH :static and :observed is
  # :verified - the static read predicted it and a live run confirmed it.
  # :verified is DERIVED, never stored, so it can only ever arise from a
  # real observation corroborating a real static read.
  #
  # Representation (decided here, documented for the merge): a PARALLEL
  # provenance map keyed by [predicate, tuple], held alongside an
  # ordinary Augure::Facts store. The facts store is untouched schema-
  # wise; it keeps its own source class (measured vs suggested) that the
  # engine's corroboration reads, so existing boolean facts and the
  # closed-schema contamination guard keep working unchanged. Static and
  # observed both map to the store's :measured class (both are tool
  # measurements the engine may trust); suggested maps to :suggested
  # (the weaker class). The finer static/observed/verified distinction
  # lives in this map and is serialized as an auditable `//` comment
  # trail the strict parser ignores on load - so a hand-edited trail can
  # never forge provenance (the loader drops it), and the guard's
  # "a marker only ever weakens a fact, never opens a gate" invariant
  # holds for the on-disk form.
  module Provenance
    STATIC = :static
    OBSERVED = :observed
    SANITIZER = :sanitizer
    SUGGESTED = :suggested
    VERIFIED = :verified # derived (static AND observed), never stored

    # Provenance class -> the Augure::Facts source class it carries.
    # The engine corroboration (Facts#measured?) trusts :measured; the
    # suggest gate treats :suggested as the weaker class.
    FACTS_SOURCE = {
      STATIC => :measured,
      OBSERVED => :measured,
      SANITIZER => :measured,
      SUGGESTED => :suggested
    }.freeze

    # A facts store plus its provenance trail. Build it empty, or wrap an
    # already-built static facts object with Trail.from_static.
    class Trail
      attr_reader :facts

      def initialize(facts = Augure::Facts.new)
        @facts = facts
        @prov = Hash.new { |h, k| h[k] = [] } # [name, tuple] => [tags]
      end

      # Wrap a static facts object (the metasm profiler output): every
      # fact it already carries is a static measurement.
      def self.from_static(facts)
        trail = new(facts)
        facts.each { |(name, tuple)| trail.send(:add_tag, STATIC, name, tuple) }
        trail
      end

      # Record a fact with a provenance class. The tuple is stored once
      # (a second class on the same tuple only extends the trail, never
      # duplicates the fact); the matching store source class is set the
      # first time the tuple is seen.
      def record(provenance, name, *args)
        unless @facts.rel(name)&.include?(args)
          @facts.add(name, *args, source: FACTS_SOURCE.fetch(provenance))
        end
        add_tag(provenance, name, args)
        self
      end

      def static(name, *args) = record(STATIC, name, *args)

      def observed(name, *args) = record(OBSERVED, name, *args)

      def sanitizer(name, *args) = record(SANITIZER, name, *args)

      def suggested(name, *args) = record(SUGGESTED, name, *args)

      # The provenance classes of a fact, with :verified derived when a
      # static read and a live observation agree.
      def provenance_of(name, *args)
        tags = @prov[[name, args]].dup
        tags << VERIFIED if tags.include?(STATIC) && tags.include?(OBSERVED)
        tags
      end

      def verified?(name, *args)
        tags = @prov[[name, args]]
        tags.include?(STATIC) && tags.include?(OBSERVED)
      end

      def observed?(name, *args)
        @prov[[name, args]].include?(OBSERVED)
      end

      def sanitizer?(name, *args)
        @prov[[name, args]].include?(SANITIZER)
      end

      # The facts file (what the engine reads) followed by an auditable
      # provenance trail as `//` comments the strict parser ignores.
      def to_s
        body = @facts.to_s.dup
        trail = @facts.filter_map do |(name, tuple)|
          tags = provenance_of(name, *tuple)
          next if tags.empty?

          "// prov #{fact_ref(name, tuple)} = #{tags.join(",")}\n"
        end
        body << "// --- provenance trail ---\n" << trail.join unless trail.empty?
        body
      end

      private

      def add_tag(provenance, name, args)
        key = [name, args]
        @prov[key] << provenance unless @prov[key].include?(provenance)
      end

      def fact_ref(name, tuple)
        types = Augure::Facts::STRING_TYPES[name]
        args = tuple.each_with_index.map do |arg, i|
          (types && types[i] == "integer") ? arg.to_s : %("#{arg}")
        end
        "#{name}(#{args.join(", ")})"
      end
    end
  end
end
