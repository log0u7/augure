# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

# V4: crashes classified into vuln CLASSES from what the C runtime and the
# tracer actually OBSERVED. The fuzzer proposes a crashing input; only a
# glibc abort message or a traced fault (access kind + region) records a
# vuln(...). An ambiguous signal records nothing.
RSpec.describe AugureProfiler::ObservedFacts, ".triage_crash" do
  before do
    skip "metasm debugger unavailable on this host" unless AugureProfiler::MetasmTrace.available?
  end

  let(:dir) { Dir.mktmpdir("augure_triage") }
  let(:trail) { AugureProfiler::Provenance::Trail.new }

  def triage(bin, input)
    described_class.triage_crash(trail, bin, input.b)
  end

  describe "glibc runtime messages (observed abort)" do
    it "records double_free from the tcache double-free abort" do
      result = triage(ProfilerBinaryBuilder.double_free(dir), "d")
      expect(result[:vuln]).to eq("double_free")
      expect(result[:evidence]).to eq(:glibc_message)
      expect(trail.observed?("vuln", "double_free")).to be true
      expect(trail.facts.rel("crash_site")).to eq([["libc"]])
    end

    it "records nothing for the same program on a benign input" do
      expect(triage(ProfilerBinaryBuilder.double_free(dir), "x")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end

    it "records heap_overflow from a corrupted-top-size abort" do
      result = triage(ProfilerBinaryBuilder.heap_top_smash(dir), "64")
      expect(result[:vuln]).to eq("heap_overflow")
      expect(result[:evidence]).to eq(:glibc_message)
      expect(trail.observed?("vuln", "heap_overflow")).to be true
    end

    it "leaves an ambiguous abort (double free OR corruption) unclassified" do
      bin = ProfilerBinaryBuilder.heap_ambiguous_abort(dir)
      expect(triage(bin, "40")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end
  end

  describe "traced faults (access kind x region)" do
    it "records heap_overflow + write_site for a write fault off the end of the heap" do
      result = triage(ProfilerBinaryBuilder.heap_run_off(dir), "400000")
      expect(result[:vuln]).to eq("heap_overflow")
      expect(result[:evidence]).to eq(:fault)
      expect(result[:access]).to eq(:write)
      expect(result[:region]).to eq(:heap)
      expect(trail.observed?("vuln", "heap_overflow")).to be true
      # the faulting store is in the program's own loop (a plain byte
      # write), so the site is the image - as in heap_over_read below.
      expect(trail.facts.rel("write_site")).to eq([["image"]])
      expect(trail.facts.rel("crash_site")).to eq([["image"]])
    end

    it "records oob_read, with no write_site, for a read fault off the end of the heap" do
      result = triage(ProfilerBinaryBuilder.heap_over_read(dir), "400000")
      expect(result[:vuln]).to eq("oob_read")
      expect(result[:access]).to eq(:read)
      expect(trail.observed?("vuln", "oob_read")).to be true
      expect(trail.facts.rel("write_site")).to be_nil
      expect(trail.facts.rel("crash_site")).to eq([["image"]])
    end

    it "records oob_write (never sof) for a stack write fault with no proven return-slot write" do
      result = triage(ProfilerBinaryBuilder.stack_run_off(dir), "3000000")
      expect(result[:vuln]).to eq("oob_write")
      expect(result[:region]).to eq(:stack)
      expect(trail.facts.rel("vuln")).to eq([["oob_write"]])
    end

    it "records oob_read for a read fault off the top of the stack" do
      result = triage(ProfilerBinaryBuilder.stack_over_read(dir), "3000000")
      expect(result[:vuln]).to eq("oob_read")
      expect(result[:region]).to eq(:stack)
    end

    it "records nothing when the input does not crash" do
      expect(triage(ProfilerBinaryBuilder.heap_run_off(dir), "16")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end
  end

  describe "precedence" do
    it "still records vuln(sof) when the return slot write is proven" do
      bin = ProfilerBinaryBuilder.dyn_overflow(dir)
      result = triage(bin, "C" * 200)
      expect(result[:vuln]).to eq("sof")
      expect(trail.observed?("vuln", "sof")).to be true
    end
  end

  describe "the abort-message table" do
    it "maps only unambiguous glibc messages to a class" do
      map = ->(msg) { described_class.glibc_abort_class(msg) }
      expect(map.call("free(): double free detected in tcache 2")).to eq("double_free")
      expect(map.call("double free or corruption (fasttop)")).to eq("double_free")
      expect(map.call("malloc(): corrupted top size")).to eq("heap_overflow")
      expect(map.call("free(): invalid next size (normal)")).to eq("heap_overflow")
      expect(map.call("corrupted size vs. prev_size")).to eq("heap_overflow")
      expect(map.call("double free or corruption (out)")).to be_nil
      expect(map.call("double free or corruption (!prev)")).to be_nil
      expect(map.call("free(): invalid pointer")).to be_nil
      expect(map.call("munmap_chunk(): invalid pointer")).to be_nil
    end
  end
end
