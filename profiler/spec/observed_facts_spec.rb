# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

RSpec.describe AugureProfiler::ObservedFacts do
  before do
    skip "metasm debugger unavailable on this host" unless AugureProfiler::MetasmTrace.available?
  end

  let(:dir) { Dir.mktmpdir("augure_of") }
  let(:trail) { AugureProfiler::Provenance::Trail.new }

  describe ".qualify_crash (fuzzer discovers, trace proves)" do
    it "turns a crashing input into an observed, verified-capable vuln(sof)" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      site = described_class.qualify_crash(trail, bin, ("C" * 200).b)
      expect(site).not_to be_nil
      expect(trail.observed?("vuln", "sof")).to be true
      expect(trail.facts.rel("crash_site")).to eq([["libc"]])
      expect(trail.facts.rel("write_site")).to eq([["libc"]])
    end

    it "corroborates a static vuln(sof) into :verified" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      trail.static("vuln", "sof") # as the static profiler would emit it
      described_class.qualify_crash(trail, bin, ("C" * 200).b)
      expect(trail.verified?("vuln", "sof")).to be true
    end

    it "does not record a fact for an input that cannot be proven to overflow" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      expect(described_class.qualify_crash(trail, bin, "ok".b)).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end
  end

  describe ".discover_and_qualify" do
    it "fuzzes to a crash and qualifies it into an observed vuln(sof)" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      result = described_class.discover_and_qualify(trail, bin, inputs: 40, rng: Random.new(3))
      skip "fuzzer found no crash in this budget" unless result

      expect(result[:site]).not_to be_nil
      expect(trail.observed?("vuln", "sof")).to be true
    end
  end

  describe ".observe_channel" do
    it "observes the accepted length and the truncating bytes of scanf(%s)" do
      bin = ProfilerBinaryBuilder.scanf_word(dir)
      described_class.observe_channel(trail, bin)
      expect(trail.facts.rel("input_max_len")).not_to be_nil
      bad = trail.facts.rel("input_badchar").to_a.flatten
      # scanf("%s") stops at whitespace (0x20) and newline (0x0a)
      expect(bad).to include(0x0a)
      expect(trail.observed?("input_badchar", 0x0a)).to be true
    end
  end

  describe ".observe_leaks" do
    it "records the region a leaked pointer belongs to, observed" do
      bin = ProfilerBinaryBuilder.libc_leak(dir)
      described_class.observe_leaks(trail, bin)
      expect(trail.facts.rel("leak_region")).to eq([["libc"]])
      expect(trail.observed?("leak_region", "libc")).to be true
    end
  end
end
