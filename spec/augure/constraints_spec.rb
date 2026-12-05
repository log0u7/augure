# frozen_string_literal: true

require "augure"
require "tmpdir"

# The shared constraint language (docs/reference.md, "Constraint
# language"; the Augure<->Lictor contract in CONTRACT-constraints.md).
# Every kind is exercised through a REAL solver in both the sat (proven)
# and unsat (refuted) directions; when no reference solver is installed
# the solver-backed examples skip with a reason (the SMT path cannot be
# faked here - a stub would make a :proven claim no solver returned).
RSpec.describe Augure::Constraints do
  solver = Augure::SmtProcess.find_solver
  with_solver = solver ? {} : {skip: "no SMT solver on PATH (apt install z3); the arithmetic path is covered below"}

  describe "the vocabulary compiles and validates" do
    it "rejects an unknown kind loudly" do
      expect { described_class.normalize({kind: "teleport"}) }.to raise_error(Augure::Error, /unknown kind/)
    end

    it "normalizes symbol and string keys to a frozen string-keyed hash" do
      c = described_class.normalize(kind: "width_fit", value: 0x10, bytes: 2)
      expect(c).to eq("kind" => "width_fit", "value" => 16, "bytes" => 2)
      expect(c).to be_frozen
    end

    it "demands the mandatory field of each kind" do
      expect { described_class.normalize(kind: "length_fit") }.to raise_error(Augure::Error, /buffer/)
      expect { described_class.normalize(kind: "offset_arith") }.to raise_error(Augure::Error, /target/)
      expect { described_class.normalize(kind: "badchars", bytes: []) }.to raise_error(Augure::Error, /bytes/)
    end
  end

  describe "solver-backed verdicts (QF_BV / QF_LIA)", **with_solver do
    def check(h)
      described_class.check(h, solver: Augure::SmtProcess.find_solver, timeout: 10)
    end

    it "nul_free: proven on a clean word, refuted on a word with a 0x00 byte" do
      expect(check(kind: "nul_free", word: 0x0102030405060708)).to include(status: :proven, feasible: true)
      expect(check(kind: "nul_free", word: 0x4011ab)).to include(status: :refuted, feasible: false)
    end

    it "badchars: proven when the word avoids the set, refuted when it carries one" do
      expect(check(kind: "badchars", bytes: [0x0a, 0x00], word: 0x41424344, width: 4))
        .to include(status: :proven, feasible: true)
      expect(check(kind: "badchars", bytes: [0x0a], word: 0x41420a44, width: 4))
        .to include(status: :refuted, feasible: false)
    end

    it "alignment: proven on an aligned address, refuted otherwise" do
      expect(check(kind: "alignment", addr: 0x401000, modulus: 0x1000)).to include(status: :proven)
      expect(check(kind: "alignment", addr: 0x401001, modulus: 0x1000)).to include(status: :refuted)
    end

    it "width_fit: proven when the value fits N bytes, refuted when it overflows (partial overwrite)" do
      expect(check(kind: "width_fit", value: 0xabcd, bytes: 2)).to include(status: :proven)
      expect(check(kind: "width_fit", value: 0x1abcd, bytes: 2)).to include(status: :refuted)
    end

    it "offset_arith: a symbolic leaked base resolves the target, unless alignment forbids it" do
      expect(check(kind: "offset_arith", target: 0x7ffff7a00000, k: 0, base_align: 0x1000))
        .to include(status: :proven, feasible: true)
      expect(check(kind: "offset_arith", target: 0x7ffff7a00123, k: 0, base_align: 0x1000))
        .to include(status: :refuted, feasible: false)
    end

    it "offset_arith: resolves the base through a non-zero displacement k" do
      expect(check(kind: "offset_arith", target: 0x401010, k: 0x10, base_align: 0x1000))
        .to include(status: :proven)
    end

    it "length_fit: proven when the payload fits, refuted when it overflows" do
      expect(check(kind: "length_fit", length: 40, buffer: 256)).to include(status: :proven)
      expect(check(kind: "length_fit", length: 300, buffer: 256)).to include(status: :refuted)
    end
  end

  describe "arithmetic-only fallback (no solver)" do
    it "decides a concrete word but never claims it was proven" do
      r = described_class.check({kind: "nul_free", word: 0x4011ab}, solver: nil)
      expect(r).to include(status: :"arithmetic-only", feasible: false)
      ok = described_class.check({kind: "length_fit", length: 40, buffer: 256}, solver: nil)
      expect(ok).to include(status: :"arithmetic-only", feasible: true)
    end

    it "is :unknown, never a silent false, when the value is symbolic" do
      expect(described_class.check({kind: "nul_free", word: nil}, solver: nil))
        .to include(status: :unknown, feasible: nil)
    end

    it "refuses to spawn a solver that is not actually present" do
      r = described_class.check({kind: "length_fit", length: 40, buffer: 256}, solver: "/no/such/solver")
      expect(r[:status]).to eq(:"arithmetic-only")
    end
  end

  # S2/S3: concrete vs symbolic proof strength. The label mapping is pure
  # (Constraints.label), so it is asserted here WITHOUT a solver; a live
  # solver run of the same shapes is validated where z3 is installed.
  describe "proof strength: what a solver verdict is allowed to claim" do
    it "reads a concrete NUL-bearing word as arithmetic-only false and, under a solver, refuted" do
      c = {kind: "nul_free", word: 0x4011ab, width: 8}
      expect(described_class.check(c)).to include(status: :"arithmetic-only", feasible: false)
      expect(described_class.label(c, :unsat)).to include(status: :refuted, feasible: false)
      expect(described_class.label(c, :sat)).to include(status: :proven, feasible: true)
    end

    it "reads a concrete badchars word with a forbidden byte the same way" do
      c = {kind: "badchars", bytes: [0x0a], word: 0x0a0b0c0d0e0f1011, width: 8}
      expect(described_class.check(c)).to include(status: :"arithmetic-only", feasible: false)
      expect(described_class.label(c, :unsat)).to include(status: :refuted, feasible: false)
    end

    it "never reports proven on a symbolic value, whatever kind" do
      [{kind: "nul_free", word: nil}, {kind: "badchars", bytes: [0], word: nil},
        {kind: "alignment", addr: nil, modulus: 16}, {kind: "width_fit", value: nil, bytes: 2},
        {kind: "length_fit", length: nil, buffer: 64}].each do |c|
        expect(described_class.symbolic?(c)).to be(true), c.inspect
        expect(described_class.label(c, :sat)).to include(status: :unknown, feasible: nil)
        expect(described_class.check(c)).to include(status: :unknown, feasible: nil)
      end
    end

    it "still lets unsat refute a symbolic value (no assignment can satisfy it)" do
      c = {kind: "badchars", bytes: (0..255).to_a, word: nil}
      expect(described_class.label(c, :unsat)).to include(status: :refuted, feasible: false)
    end

    it "keeps unknown for a timed-out or garbage verdict, concrete or not" do
      expect(described_class.label({kind: "nul_free", word: 1}, :unknown)).to include(status: :unknown, feasible: nil)
    end

    it "never lets a solver `sat` prove a symbolic value, even through check" do
      Dir.mktmpdir do |dir|
        stub = File.join(dir, "z3")
        File.write(stub, "#!/bin/sh\ncat >/dev/null\necho sat\n")
        File.chmod(0o755, stub)
        expect(described_class.check({kind: "nul_free", word: nil}, solver: stub))
          .to include(status: :unknown, feasible: nil)
      end
    end
  end

  describe "offset_arith: base_align is what makes the proof real" do
    let(:target) { 0x7ffff7a00000 }

    it "is a weak, arithmetic-only answer without base_align, even with a solver" do
      Dir.mktmpdir do |dir|
        stub = File.join(dir, "z3")
        File.write(stub, "#!/bin/sh\ncat >/dev/null\necho sat\n")
        File.chmod(0o755, stub)
        c = {kind: "offset_arith", target: target, k: 0x1234}
        expect(described_class.trivially_satisfiable?(c)).to be(true)
        expect(described_class.check(c, solver: stub)).to include(status: :"arithmetic-only", feasible: true)
        expect(described_class.check(c)).to include(status: :"arithmetic-only", feasible: true)
      end
    end

    it "is decisive with base_align: arithmetic false when target-k is misaligned, proven/refuted by label" do
      c = {kind: "offset_arith", target: target, k: 0x123, base_align: 0x1000}
      expect(described_class.trivially_satisfiable?(c)).to be(false)
      expect(described_class.check(c)).to include(status: :"arithmetic-only", feasible: false)
      expect(described_class.label(c, :unsat)).to include(status: :refuted, feasible: false)
      ok = {kind: "offset_arith", target: target, k: 0, base_align: 0x1000}
      expect(described_class.check(ok)).to include(status: :"arithmetic-only", feasible: true)
      expect(described_class.label(ok, :sat)).to include(status: :proven, feasible: true)
    end
  end
end
