# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

RSpec.describe AugureProfiler::MetasmTrace do
  before do
    skip "metasm debugger unavailable on this host" unless described_class.available?
  end

  let(:dir) { Dir.mktmpdir("augure_mt") }

  describe ".write_site" do
    it "proves the instruction that overwrites the return slot with input bytes" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      site = described_class.write_site(bin, ("B" * 200).b)
      expect(site).not_to be_nil
      expect(site[:carries_input]).to be true
      expect(site[:instruction]).to be_a(Integer)
      # the strcpy copy lands in libc: attributed by runtime module, not name
      expect(site[:module].to_s).to include("libc")
    end

    it "returns nil when the input does not reach the return slot" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      expect(described_class.write_site(bin, "short".b)).to be_nil
    end
  end

  describe ".runtime_map" do
    it "reports the regions the loader mapped, as ranges" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      map = described_class.runtime_map(bin)
      expect(map[:libc]).to be_a(Array)
      expect(map[:stack]).to be_a(Array)
      expect(map[:libc].first).to be < map[:libc].last
    end
  end

  describe ".accepted_length" do
    it "observes the length the input path accepted" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      # 32 bytes, no NUL: strcpy copies all of them into the buffer path
      expect(described_class.accepted_length(bin, ("A" * 32).b)).to be >= 32
    end
  end

  describe ".leaks" do
    it "classifies a leaked program-image pointer by range" do
      bin = ProfilerBinaryBuilder.image_leak(dir)
      regions = described_class.leaks(bin, "").map { |l| l[:region] }
      expect(regions).to include(:pie)
    end

    it "classifies a leaked libc pointer by range (not by symbol)" do
      bin = ProfilerBinaryBuilder.libc_leak(dir)
      regions = described_class.leaks(bin, "").map { |l| l[:region] }
      expect(regions).to include(:libc)
    end
  end
end
