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

  describe ".write_site attribution by writer kind (D3)" do
    let(:flood) { ("C" * 200).b }

    def image?(site, bin)
      File.realpath(site[:module]) == File.realpath(bin)
    end

    it "attributes a libc-routine write (strcpy) to libc: the PC is libc code" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      site = described_class.write_site(bin, flood)
      expect(AugureProfiler::ObservedFacts.region_label(site[:module], bin)).to eq("libc")
      expect(site[:via]).to be_nil # a user-mode write: the watchpoint proved it
    end

    it "attributes a write by the program's own inlined code to the image" do
      bin = ProfilerBinaryBuilder.inline_overflow(dir)
      site = described_class.write_site(bin, flood)
      expect(site).not_to be_nil
      expect(AugureProfiler::ObservedFacts.region_label(site[:module], bin)).to eq("image")
      expect(site[:via]).to be_nil
    end

    it "attributes a read()-syscall overflow to the user call site, not libc" do
      # The kernel writes the slot: a hardware watchpoint never fires (no
      # user PC exists for the write), so the watchpoint pass proves
      # nothing. The syscall pass proves it instead: the slot is intact at
      # the syscall-entry stop and carries the input at the exit stop of
      # the SAME syscall. The call site is the validated return address
      # (preceded by a call instruction, inside the image) read off the
      # stack at that stop.
      bin = ProfilerBinaryBuilder.read_overflow(dir)
      site = described_class.write_site(bin, flood)
      expect(site).not_to be_nil
      expect(site[:via]).to eq(:syscall)
      expect(site[:carries_input]).to be true
      expect(image?(site, bin)).to be true
      expect(AugureProfiler::ObservedFacts.region_label(site[:module], bin)).to eq("image")
      # the instruction is the call's return address: directly preceded by a call
      expect(site[:call_site]).to be true
    end

    it "does not attribute a read() that stays inside its buffer" do
      bin = ProfilerBinaryBuilder.read_overflow(dir)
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
