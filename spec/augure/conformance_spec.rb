# frozen_string_literal: true

require "augure"
require "augure/conformance"

# N6: the second, independent derivation of the honesty labels and of the
# class-vs-buildable distinction. Synthetic shapes only; no corpus entry
# and no evaluation target is used or pinned.
RSpec.describe Augure::Conformance do
  let(:shapes) do
    [
      {kind: "nul_free", word: 0x4141414141414141, width: 8},
      {kind: "nul_free", word: 0x0041414141414141, width: 8},
      {kind: "nul_free", word: 0x0041414141414141, width: 7},
      {kind: "nul_free", word: -1, width: 8},
      {kind: "nul_free", word: nil, width: 8},
      {kind: "badchars", word: 0x4141414141414141, bytes: [0x0a, 0x20], width: 8},
      {kind: "badchars", word: 0x4141414141410a41, bytes: [0x0a], width: 8},
      {kind: "badchars", word: nil, bytes: [0x0a]},
      {kind: "alignment", addr: 0x1000, modulus: 16},
      {kind: "alignment", addr: 0x1008, modulus: 16},
      {kind: "alignment", addr: nil, modulus: 16},
      {kind: "width_fit", value: 0xff, bytes: 1},
      {kind: "width_fit", value: 0x100, bytes: 1},
      {kind: "width_fit", value: -1, bytes: 4},
      {kind: "width_fit", value: -1, bytes: 8},
      {kind: "width_fit", value: nil, bytes: 2},
      {kind: "offset_arith", target: 0x7f0000001000, k: 0x10},
      {kind: "offset_arith", target: 0x7f0000001000, k: 0x10, base_align: 16},
      {kind: "offset_arith", target: 0x7f0000001008, k: 0x0, base_align: 16},
      {kind: "length_fit", length: 40, buffer: 256},
      {kind: "length_fit", length: 300, buffer: 256},
      {kind: "length_fit", length: nil, buffer: 256}
    ].freeze
  end

  describe ".constraints" do
    it "agrees with the registry on every vocabulary shape (arithmetic-only path)" do
      report = described_class.constraints(shapes)
      expect(report.mismatches).to eq([])
      expect(report.checked).to be >= shapes.size
      expect(report).to be_ok
    end

    it "re-derives the honesty label: concrete -> arithmetic-only, symbolic -> unknown" do
      ref = described_class.reference_check(kind: "nul_free", word: nil)
      expect(ref).to eq(kind: "nul_free", status: :unknown, feasible: nil)
      ref = described_class.reference_check(kind: "alignment", addr: 0x1008, modulus: 16)
      expect(ref).to eq(kind: "alignment", status: :"arithmetic-only", feasible: false)
    end

    it "never lets the arithmetic path claim :proven" do
      shapes.each do |s|
        expect(described_class.reference_check(s)[:status]).not_to eq(:proven)
      end
    end

    it "DETECTS a divergent registry (it is not a rubber stamp)" do
      allow(Augure::Constraints).to receive(:check).and_return({kind: "nul_free", status: :proven, feasible: true})
      report = described_class.constraints([{kind: "nul_free", word: 0x41, width: 1}])
      expect(report).not_to be_ok
      expect(report.mismatches.first).to include(:subject, :expected, :actual)
    end
  end

  describe ".solver_labels" do
    it "cross-checks the solver-verdict -> honest-status mapping without a solver" do
      report = described_class.solver_labels(shapes)
      expect(report.mismatches).to eq([])
      # 4 verdicts per shape
      expect(report.checked).to eq(shapes.size * 4)
    end

    it "pins the honesty rules: sat on a symbolic value is unknown, unsat is refuted" do
      expect(described_class.reference_label({kind: "nul_free", word: nil}, :sat)[:status]).to eq(:unknown)
      expect(described_class.reference_label({kind: "nul_free", word: nil}, :unsat)[:status]).to eq(:refuted)
      expect(described_class.reference_label({kind: "nul_free", word: 1}, :sat)[:status]).to eq(:proven)
      expect(described_class.reference_label({kind: "nul_free", word: 1}, :timeout)[:status]).to eq(:unknown)
    end

    it "DETECTS a mislabeled mapping" do
      allow(Augure::Constraints).to receive(:label).and_return({kind: "nul_free", status: :proven, feasible: true})
      expect(described_class.solver_labels([{kind: "nul_free", word: nil}])).not_to be_ok
    end
  end

  describe ".decision (class vs buildable)" do
    def pack(technique, priors:, build: nil)
      data = {
        "technique" => technique, "author" => "spec", "source" => "spec",
        "rules" => [{"id" => "app_#{technique}", "head" => ["applicable", technique],
                     "conditions" => [%w[fact vuln sof]]}],
        "kb" => [{"id" => "#{technique}_001", "technique" => technique, "description" => "x", "success_rate" => 0.5}],
        "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
        "priors" => priors
      }
      data["build"] = build.merge("technique" => technique) if build
      Augure::Pack.load_hash(data)
    end

    let(:facts) { %(vuln("sof").\nnx("true").\n) }
    let(:strong) { pack("zz_strong", priors: [19, 1]) }
    let(:weak) { pack("aa_weak", priors: [2, 18], build: {"layout" => [["padding", "measured_offset"], %w[qword win]]}) }
    let(:nul) do
      pack("mm_nul", priors: [9, 1], build: {"layout" => [%w[qword win]], "properties" => ["embedded_nul"]})
    end

    it "confirms class != buildable on a synthetic pack set" do
      report = described_class.buildability(facts: facts, packs: [strong, weak])
      expect(report.mismatches).to eq([])
      expect(report.reference[:class_ranking].first).to eq("zz_strong")
      expect(report.reference[:buildable_ranking]).to eq(%w[aa_weak])
    end

    it "confirms the consumer-buildable list lifts a technique into the buildable ranking" do
      report = described_class.buildability(facts: facts, packs: [strong, weak], buildable: %w[zz_strong])
      expect(report.mismatches).to eq([])
      expect(report.reference[:buildable_ranking]).to eq(%w[zz_strong aa_weak])
    end

    it "confirms a fact-imposed nul_free constraint removes a NUL-declaring pack from the buildable ranking" do
      report = described_class.buildability(facts: facts + %(sink("strcpy").\n), packs: [nul, weak])
      expect(report.mismatches).to eq([])
      expect(report.reference[:class_ranking]).to include("mm_nul")
      expect(report.reference[:buildable_ranking]).not_to include("mm_nul")
      expect(report.reference[:nul_free_checks]["mm_nul"]).to eq(:"arithmetic-only")
    end

    it "derives embedded_nul from a concrete const word, byte by byte, per variant" do
      variants = {"variants" => [
        {"name" => "bad", "layout" => [["qword", "const:18367622009667905"]]},
        {"name" => "clean", "layout" => [["qword", "const:4702111234474983745"]]}
      ]}
      all_bad = {"variants" => [{"name" => "bad", "layout" => [["qword", "const:18367622009667905"]]}]}
      survivor = pack("pp_two", priors: [5, 5], build: variants)
      doomed = pack("qq_one", priors: [5, 5], build: all_bad)
      report = described_class.buildability(facts: facts + %(sink("strcpy").\n), packs: [survivor, doomed])
      expect(report.mismatches).to eq([])
      expect(report.reference[:buildable_ranking]).to eq(%w[pp_two])
      expect(report.reference[:nul_free_checks]).to eq("pp_two" => :"arithmetic-only", "qq_one" => :"arithmetic-only")
    end

    it "DETECTS a tampered decision: a class ranking reordered by buildability" do
      decision = Augure::Pipeline.analyze(facts: facts, packs: [strong, weak], plan: false)
      decision[:class_ranking] = decision[:class_ranking].reverse
      report = described_class.compare_decision(decision, facts: facts, packs: [strong, weak])
      expect(report).not_to be_ok
      expect(report.mismatches.map { |m| m[:subject] }).to include("class_ranking")
    end

    it "DETECTS an unbuildable technique leaking into the buildable ranking" do
      f = facts + %(sink("strcpy").\n)
      decision = Augure::Pipeline.analyze(facts: f, packs: [nul, weak], plan: false)
      decision[:buildable_ranking] = decision[:class_ranking]
      report = described_class.compare_decision(decision, facts: f, packs: [nul, weak])
      expect(report.mismatches.map { |m| m[:subject] }).to include("buildable_ranking")
    end

    it "DETECTS a verified check that claims more than the arithmetic path can" do
      decision = Augure::Pipeline.analyze(facts: facts, packs: [weak], plan: false)
      decision[:verified]["aa_weak"][:checks]["payload_fits"][:status] = :proven
      report = described_class.compare_decision(decision, facts: facts, packs: [weak])
      expect(report.mismatches.map { |m| m[:subject] }).to include("verified.aa_weak.payload_fits")
    end
  end
end
