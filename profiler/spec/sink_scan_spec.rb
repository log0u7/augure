# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

# V5: broader static sink detection. A sink is a STATIC fact - a
# vuln_hint saying "this call site is a candidate" - corroborated into a
# vuln(...) only by the dynamic triage. The scan never claims a vuln.
RSpec.describe AugureProfiler::SinkScan do
  let(:dir) { Dir.mktmpdir("augure_sinks") }

  def labels(bin)
    described_class.scan(bin).map { |s| s[:label] }.uniq.sort
  end

  describe ".scan (call sites through the PLT)" do
    it "flags gets and strcat as unbounded copies" do
      expect(labels(ProfilerBinaryBuilder.sink_gets(dir))).to eq(["unbounded_copy"])
      expect(labels(ProfilerBinaryBuilder.sink_strcat(dir))).to eq(["unbounded_copy"])
    end

    it "flags sprintf and vsprintf as unbounded formatted writes" do
      expect(labels(ProfilerBinaryBuilder.sink_sprintf(dir))).to include("unbounded_copy")
      expect(labels(ProfilerBinaryBuilder.sink_vsprintf(dir))).to include("unbounded_copy")
    end

    it "flags memcpy/memmove with a runtime length as a candidate, a constant length separately" do
      expect(labels(ProfilerBinaryBuilder.sink_memcpy_variable(dir))).to eq(["sized_copy"])
      expect(labels(ProfilerBinaryBuilder.sink_memmove_variable(dir))).to eq(["sized_copy"])
      expect(labels(ProfilerBinaryBuilder.sink_memcpy_constant(dir))).to eq(["sized_copy_const"])
    end

    it "flags read() with a runtime length vs a constant length" do
      expect(labels(ProfilerBinaryBuilder.sink_read_variable(dir))).to eq(["fd_read"])
      expect(labels(ProfilerBinaryBuilder.sink_read_constant(dir))).to eq(["fd_read_const"])
    end

    it "labels a runtime-size formatted write and a runtime-count append as candidates" do
      expect(labels(ProfilerBinaryBuilder.sink_snprintf_variable(dir))).to eq(["sized_format"])
      expect(labels(ProfilerBinaryBuilder.sink_vsnprintf_variable(dir))).to eq(["sized_format"])
      expect(labels(ProfilerBinaryBuilder.sink_strncat_variable(dir))).to eq(["sized_append"])
      expect(labels(ProfilerBinaryBuilder.sink_snprintf_nonliteral(dir))).to eq(["format_nonliteral"])
      expect(labels(ProfilerBinaryBuilder.sink_snprintf_safe(dir))).to eq([])
      expect(labels(ProfilerBinaryBuilder.sink_vsnprintf_safe(dir))).to eq([])
      expect(labels(ProfilerBinaryBuilder.sink_strncat_constant(dir))).to eq([])
    end

    it "flags heap presence (alloc and free call sites)" do
      expect(labels(ProfilerBinaryBuilder.sink_heap(dir))).to eq(%w[heap_alloc heap_free])
    end

    it "flags a printf-family call whose format is not a literal" do
      expect(labels(ProfilerBinaryBuilder.sink_printf_nonliteral(dir))).to eq(["format_nonliteral"])
      expect(labels(ProfilerBinaryBuilder.sink_fprintf_nonliteral(dir))).to eq(["format_nonliteral"])
    end

    it "does not flag a printf with a literal format, nor a binary with no dangerous call" do
      expect(labels(ProfilerBinaryBuilder.sink_printf_literal(dir))).to eq([])
      expect(labels(ProfilerBinaryBuilder.sink_none(dir))).to eq([])
    end

    it "records the call site address and the libc function, generic of any target" do
      site = described_class.scan(ProfilerBinaryBuilder.sink_gets(dir)).first
      expect(site[:function]).to eq("gets")
      expect(site[:site]).to be_a(Integer)
    end
  end

  describe "Profiler#facts" do
    it "emits the labels as static vuln_hint facts, never a vuln" do
      bin = ProfilerBinaryBuilder.sink_heap(dir)
      facts = AugureProfiler::Profiler.new(bin).facts
      hints = facts.rel("vuln_hint").flatten
      expect(hints).to include("static_sink:heap_alloc", "static_sink:heap_free")
      expect(facts.rel("vuln")).to be_nil
    end

    it "carries the hints as :static provenance on the trail" do
      bin = ProfilerBinaryBuilder.sink_memcpy_variable(dir)
      trail = AugureProfiler::Profiler.new(bin).profile
      expect(trail.provenance_of("vuln_hint", "static_sink:sized_copy")).to eq([:static])
    end

    it "emits no sink hint for a clean binary" do
      facts = AugureProfiler::Profiler.new(ProfilerBinaryBuilder.sink_none(dir)).facts
      expect(Array(facts.rel("vuln_hint")).flatten.grep(/static_sink/)).to be_empty
    end
  end

  describe "Profiler#facts sink(NAME)" do
    def sinks(bin)
      Array(AugureProfiler::Profiler.new(bin).facts.rel("sink")).flatten.sort
    end

    it "emits sink(vsprintf) for the va_list formatted write, nothing on a clean binary" do
      expect(sinks(ProfilerBinaryBuilder.sink_vsprintf(dir))).to eq(["vsprintf"])
      expect(sinks(ProfilerBinaryBuilder.sink_none(dir))).to eq([])
    end

    it "emits sink(memcpy)/sink(memmove) for a runtime length only" do
      expect(sinks(ProfilerBinaryBuilder.sink_memcpy_variable(dir))).to eq(["memcpy"])
      expect(sinks(ProfilerBinaryBuilder.sink_memmove_variable(dir))).to eq(["memmove"])
      expect(sinks(ProfilerBinaryBuilder.sink_memcpy_constant(dir))).to eq([])
    end

    it "emits sink(printf)/sink(fprintf) for a non-literal format only" do
      expect(sinks(ProfilerBinaryBuilder.sink_printf_nonliteral(dir))).to eq(["printf"])
      expect(sinks(ProfilerBinaryBuilder.sink_fprintf_nonliteral(dir))).to eq(["fprintf"])
      expect(sinks(ProfilerBinaryBuilder.sink_printf_literal(dir))).to eq([])
    end

    it "emits the heap indicators malloc and free, calloc and realloc, nothing without a heap call" do
      expect(sinks(ProfilerBinaryBuilder.sink_heap(dir))).to eq(%w[free malloc])
      expect(sinks(ProfilerBinaryBuilder.sink_heap_resize(dir))).to eq(%w[calloc realloc])
    end

    it "emits sink(snprintf) for a runtime size or a non-literal format, not for a bounded literal call" do
      expect(sinks(ProfilerBinaryBuilder.sink_snprintf_variable(dir))).to eq(["snprintf"])
      expect(sinks(ProfilerBinaryBuilder.sink_snprintf_nonliteral(dir))).to eq(["snprintf"])
      expect(sinks(ProfilerBinaryBuilder.sink_snprintf_safe(dir))).to eq([])
    end

    it "emits sink(vsnprintf) for a runtime size, not for a bounded literal call" do
      expect(sinks(ProfilerBinaryBuilder.sink_vsnprintf_variable(dir))).to eq(["vsnprintf"])
      expect(sinks(ProfilerBinaryBuilder.sink_vsnprintf_safe(dir))).to eq([])
    end

    it "emits sink(strncat) for a runtime count, not for a constant one" do
      expect(sinks(ProfilerBinaryBuilder.sink_strncat_variable(dir))).to eq(["strncat"])
      expect(sinks(ProfilerBinaryBuilder.sink_strncat_constant(dir))).to eq([])
    end

    it "keeps the NUL-terminated sinks to the frame read (a candidate must not impose nul_free)" do
      expect(sinks(ProfilerBinaryBuilder.sink_sprintf(dir))).to eq([])
      expect(sinks(ProfilerBinaryBuilder.sink_strcat(dir))).to eq([])
    end

    it "never synthesizes a vuln from a static sink and tags it :static" do
      trail = AugureProfiler::Profiler.new(ProfilerBinaryBuilder.sink_vsprintf(dir)).profile
      expect(trail.facts.rel("vuln")).to be_nil
      expect(trail.provenance_of("sink", "vsprintf")).to eq([:static])
    end
  end

  describe "the derivation rules" do
    it "never derive a vuln from any static_sink hint (the engine matches hints by regex)" do
      described_class::LABELS.each do |label|
        f = Augure::Facts.parse(%(vuln_hint("static_sink:#{label}").\n))
        derived = Augure::Engine.new(f).run.derived("vuln")
        expect(derived).to be_empty, "static_sink:#{label} derived #{derived.inspect}"
      end
    end
  end
end
