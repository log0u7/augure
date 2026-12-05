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

    it "records a read()-syscall overflow as an observed sof at the image call site" do
      bin = ProfilerBinaryBuilder.read_overflow(dir)
      site = described_class.qualify_crash(trail, bin, ("C" * 200).b)
      expect(site).not_to be_nil
      expect(trail.observed?("vuln", "sof")).to be true
      expect(trail.facts.rel("write_site")).to eq([["image"]])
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
    def badchars
      trail.facts.rel("input_badchar").to_a.flatten.sort
    end

    it "observes the accepted length and EXACTLY the whitespace bytes scanf(%s) stops at" do
      bin = ProfilerBinaryBuilder.scanf_word(dir)
      described_class.observe_channel(trail, bin)
      expect(trail.facts.rel("input_max_len")).not_to be_nil
      # isspace() in the C locale: \t \n \v \f \r and space - nothing else
      expect(badchars).to eq([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20])
      expect(trail.observed?("input_badchar", 0x0a)).to be true
    end

    it "finds every byte of a custom filter's reject set, including ones outside the old 4-byte list" do
      bin = ProfilerBinaryBuilder.byte_filter(dir)
      described_class.observe_channel(trail, bin)
      expect(badchars).to eq(ProfilerBinaryBuilder::FILTER_REJECTS.sort)
      # the old fixed candidates {0x00,0x0a,0x20,0xff}: 0x20 and 0xff pass here
      expect(badchars).not_to include(0x20, 0xff)
    end

    it "records the badchars with :observed provenance" do
      bin = ProfilerBinaryBuilder.byte_filter(dir)
      described_class.observe_channel(trail, bin)
      expect(trail.provenance_of("input_badchar", 0x2f)).to eq([:observed])
    end

    it "does not blame an innocent byte for a LENGTH cap" do
      bin = ProfilerBinaryBuilder.capped_input(dir)
      described_class.observe_channel(trail, bin)
      expect(trail.facts.rel("input_badchar")).to be_nil
    end

    it "honours a narrowed candidate list (the sweep is a default, not a requirement)" do
      bin = ProfilerBinaryBuilder.byte_filter(dir)
      described_class.observe_channel(trail, bin, bad_candidates: [0x0a, 0x20, 0x80])
      expect(badchars).to eq([0x0a, 0x80])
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
