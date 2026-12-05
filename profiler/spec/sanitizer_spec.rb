# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

# V2: an AddressSanitizer / UBSan report parsed into OBSERVED vuln facts.
# The backend needs the target's SOURCE (it builds its own -fsanitize
# binary); without one it records nothing. MemorySanitizer (uninit) needs
# clang and is out of reach: no uninit is ever claimed here.
RSpec.describe AugureProfiler::Sanitizer do
  let(:trail) { AugureProfiler::Provenance::Trail.new }
  let(:dir) { Dir.mktmpdir("augure_san") }

  def observe(name, input)
    described_class.observe(trail, source: ProfilerBinaryBuilder.sanitizer_source(name, dir), input: input)
  end

  def vulns = (trail.facts.rel("vuln") || []).flatten.sort

  describe ".parse (canned reports, no compiler)" do
    def asan(kind, access, size, tail = "")
      <<~R
        =================================================================
        ==1==ERROR: AddressSanitizer: #{kind} on address 0x602000000018 at pc 0x1 bp 0x2 sp 0x3
        #{access} of size #{size} at 0x602000000018 thread T0
            #0 0x4 in __interceptor_memset (/usr/lib/x86_64-linux-gnu/libasan.so.8+0x5)
            #1 0x6 in main /tmp/t/prog.c:9
            #2 0x7 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x8)
        #{tail}
      R
    end

    it "reads heap-buffer-overflow WRITE as heap_overflow + oob_write at the user frame" do
      f = described_class.parse(asan("heap-buffer-overflow", "WRITE", 32,
        "0x602000000018 is located 0 bytes after 8-byte region [0x602000000010,0x602000000018)"))
      expect(f[:classes]).to eq(%w[heap_overflow oob_write])
      expect(f[:access]).to eq(:write)
      expect(f[:frame]).to include(function: "main", line: 9)
    end

    it "prefers off_by_one when ONE byte lands exactly past the object" do
      f = described_class.parse(asan("heap-buffer-overflow", "WRITE", 1,
        "0x602000000018 is located 0 bytes after 8-byte region [0x602000000010,0x602000000018)"))
      expect(f[:classes]).to eq(["off_by_one"])
    end

    it "does not call a one-byte write 12 bytes past the object off_by_one" do
      f = described_class.parse(asan("heap-buffer-overflow", "WRITE", 1,
        "0x602000000018 is located 12 bytes after 8-byte region [0x602000000010,0x602000000018)"))
      expect(f[:classes]).to eq(%w[heap_overflow oob_write])
    end

    it "reads a heap READ as oob_read" do
      expect(described_class.parse(asan("heap-buffer-overflow", "READ", 1))[:classes]).to eq(["oob_read"])
    end

    it "reads stack and global overflows by access kind" do
      expect(described_class.parse(asan("stack-buffer-overflow", "WRITE", 9))[:classes]).to eq(["oob_write"])
      expect(described_class.parse(asan("stack-buffer-overflow", "READ", 9))[:classes]).to eq(["oob_read"])
      expect(described_class.parse(asan("global-buffer-overflow", "WRITE", 9))[:classes]).to eq(["oob_write"])
      expect(described_class.parse(asan("global-buffer-overflow", "READ", 9))[:classes]).to eq(["oob_read"])
    end

    it "reads use-after-free and double-free" do
      expect(described_class.parse(asan("heap-use-after-free", "WRITE", 1))[:classes]).to eq(["uaf"])
      report = "==1==ERROR: AddressSanitizer: attempting double-free on 0x602000000010 in thread T0:\n" \
        "    #0 0x1 in free (/usr/lib/x86_64-linux-gnu/libasan.so.8+0x2)\n    #1 0x3 in main /tmp/t/prog.c:7\n"
      f = described_class.parse(report)
      expect(f[:classes]).to eq(["double_free"])
      expect(f[:frame]).to include(function: "main", line: 7)
    end

    it "reads UBSan signed overflow and shifts as int_overflow, with the site" do
      f = described_class.parse("/tmp/t/prog.c:8:9: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n")
      expect(f[:classes]).to eq(["int_overflow"])
      expect(f[:frame]).to include(line: 8)
      s = described_class.parse("/tmp/t/prog.c:4:9: runtime error: shift exponent 40 is too large for 32-bit type 'int'\n")
      expect(s[:classes]).to eq(["int_overflow"])
    end

    it "never infers a class the report did not state" do
      expect(described_class.parse("")).to be_nil
      expect(described_class.parse("hello world\n")).to be_nil
      expect(described_class.parse(asan("SEGV", "READ", 8))).to be_nil
      expect(described_class.parse("/t/p.c:1:1: runtime error: load of null pointer of type 'int'\n")).to be_nil
    end
  end

  describe "the backend (gcc -fsanitize)", if: described_class.available? do
    it "observes heap_overflow + oob_write from a heap write, with :sanitizer provenance" do
      expect(observe(:heap_write, "32\n")).not_to be_nil
      expect(vulns).to eq(%w[heap_overflow oob_write])
      expect(trail.provenance_of("vuln", "heap_overflow")).to eq([:sanitizer])
      expect(trail.facts.measured?("vuln", "heap_overflow")).to be true
      expect(trail.facts.rel("crash_site")).to eq([["image"]])
      expect(trail.facts.rel("write_site")).to eq([["image"]])
    end

    it "is not an :observed (debugger) fact: the tool, not a live trace, saw it" do
      observe(:heap_write, "32\n")
      expect(trail.observed?("vuln", "heap_overflow")).to be false
      expect(trail.sanitizer?("vuln", "heap_overflow")).to be true
    end

    it "observes off_by_one for a one-byte store exactly past the object" do
      observe(:heap_off_by_one, "8\n")
      expect(vulns).to eq(["off_by_one"])
    end

    it "observes oob_read from a heap read" do
      observe(:heap_read, "20\n")
      expect(vulns).to eq(["oob_read"])
      expect(trail.facts.rel("write_site")).to be_nil
    end

    it "observes oob_write from a stack overflow (sof needs a proven return-slot write)" do
      observe(:stack_write, "64\n")
      expect(vulns).to eq(["oob_write"])
    end

    it "observes oob_write from a global overflow" do
      observe(:global_write, "64\n")
      expect(vulns).to eq(["oob_write"])
    end

    it "observes uaf" do
      observe(:use_after_free, "1\n")
      expect(vulns).to eq(["uaf"])
    end

    it "observes double_free" do
      observe(:double_free, "1\n")
      expect(vulns).to eq(["double_free"])
    end

    it "observes int_overflow from UBSan" do
      observe(:signed_overflow, "1\n")
      expect(vulns).to eq(["int_overflow"])
    end

    it "records NOTHING for a benign input on a buggy program" do
      expect(observe(:heap_write, "4\n")).to be_nil
      expect(observe(:use_after_free, "0\n")).to be_nil
      expect(observe(:signed_overflow, "0\n")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end

    it "records NOTHING for a clean build on any input" do
      expect(observe(:clean, "64\n")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end

    it "raises loudly on source that does not compile" do
      bad = File.join(dir, "bad.c")
      File.write(bad, "int main(void) { return }")
      expect { described_class.observe(trail, source: bad, input: "1\n") }
        .to raise_error(described_class::BuildError)
    end

    it "runs a pre-built -fsanitize binary without any source" do
      bin = described_class.build(ProfilerBinaryBuilder.sanitizer_source(:double_free, dir), dir: dir)
      described_class.observe(trail, binary: bin, input: "1\n")
      expect(vulns).to eq(["double_free"])
    end

    it "leaves an existing sof untouched and adds only what the report states" do
      trail.observed("vuln", "sof")
      observe(:stack_write, "64\n")
      expect(vulns).to eq(%w[oob_write sof])
    end
  end

  describe "without a sanitizer build" do
    it "emits nothing when no source and no binary is supplied" do
      expect(described_class.observe(trail, input: "1\n")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end

    it "emits nothing when no compiler is available" do
      allow(described_class).to receive(:available?).and_return(false)
      src = ProfilerBinaryBuilder.sanitizer_source(:double_free, dir)
      expect(described_class.observe(trail, source: src, input: "1\n")).to be_nil
      expect(trail.facts.rel("vuln")).to be_nil
    end
  end

  describe "as an enrichment of the crash-qualify path" do
    before do
      skip "metasm debugger unavailable on this host" unless AugureProfiler::MetasmTrace.available?
    end

    # an off-by-one store inside malloc's slack does not crash a plain
    # build: nothing else can classify it, only the sanitizer sees it.
    it "adds sanitizer facts through ObservedFacts.triage_crash(source:) when nothing else classified" do
      src = ProfilerBinaryBuilder.sanitizer_source(:heap_off_by_one, dir)
      plain = ProfilerBinaryBuilder.build(src, File.join(dir, "plain"), ["-no-pie", "-g"])
      result = AugureProfiler::ObservedFacts.triage_crash(trail, plain, "8\n".b, source: src)
      expect(result[:evidence]).to eq(:sanitizer)
      expect(result[:vuln]).to eq("off_by_one")
      expect(trail.sanitizer?("vuln", "off_by_one")).to be true
    end

    it "is optional: no source, no sanitizer fact" do
      src = ProfilerBinaryBuilder.sanitizer_source(:heap_off_by_one, dir)
      plain = ProfilerBinaryBuilder.build(src, File.join(dir, "plain"), ["-no-pie", "-g"])
      AugureProfiler::ObservedFacts.triage_crash(trail, plain, "8\n".b)
      expect(trail.sanitizer?("vuln", "off_by_one")).to be false
    end

    it "is reachable from Profiler#profile(source:) with a crash input" do
      src = ProfilerBinaryBuilder.sanitizer_source(:heap_off_by_one, dir)
      plain = ProfilerBinaryBuilder.build(src, File.join(dir, "plain"), ["-no-pie", "-g"])
      result = AugureProfiler::Profiler.new(plain).profile(dynamic: true, crash_input: "8\n".b, source: src)
      expect(result.sanitizer?("vuln", "off_by_one")).to be true
    end
  end
end
