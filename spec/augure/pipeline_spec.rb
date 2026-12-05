# frozen_string_literal: true

require "augure"
require "json"

RSpec.describe Augure::Pipeline do
  let(:facts_text) do
    "nx(\"true\").\npie(\"false\").\ncanary(\"false\").\n" \
      "plt(\"system\").\ngadget(\"pop_rdi_ret\", 4198400).\n" \
      "vuln_hint(\"unsafe_func:gets\").\n"
  end

  describe ".analyze" do
    it "falls back to the arithmetic path and marks it arithmetic-only when no solver is given" do
      # ADR 0004: SMT is wired as a check registry, but the pipeline never
      # spawns a solver the consumer did not ask for. Without one, the
      # checks run on the Ruby fast path and say so - never :proven.
      result = described_class.analyze(facts: facts_text)
      check = result[:verified]["ret2plt"][:checks]["payload_fits"]
      expect(check[:status]).to eq(:"arithmetic-only")
      expect(check[:feasible]).to be(true)
    end

    it "returns the full decision with provenance" do
      result = described_class.analyze(facts: facts_text)
      expect(result).to include(:applicable, :verified, :selected, :plan, :explain)
      expect(result[:applicable]).to include("ret2plt")
      expect(result[:selected]).to eq("ret2plt")
      prov = result[:explain][:provenance]["ret2plt"]
      expect(prov).not_to be_empty
      expect(prov.first[:rule]).to eq(:app_ret2plt)
      expect(prov.first[:evidence]).to include(%w[vuln sof])
    end

    it "merges AG priors with KB priors" do
      # ret2plt: AG (15,5) + KB (16.7,3.3) = (31.7, 8.3) -> mean 0.7925
      bandit = described_class.selector
      expect(bandit.arm("ret2plt").alpha).to be_within(1e-9).of(31.7)
      expect(bandit.arm("ret2plt").mean.round(4)).to eq(0.7925)
    end

    it "accepts explicit priors overriding the defaults" do
      bandit = described_class.selector(priors: {"rop" => [1, 1]})
      expect(bandit.arm("rop").alpha).to eq(1)
    end

    it "is deterministic for a fixed seed" do
      a = described_class.analyze(facts: facts_text, seed: 42)
      b = described_class.analyze(facts: facts_text, seed: 42)
      expect(a).to eq(b)
    end

    it "returns an empty decision when nothing is applicable" do
      result = described_class.analyze(facts: "relro(\"none\").\n")
      expect(result[:applicable]).to be_empty
      expect(result[:selected]).to be_nil
    end
  end

  describe "SMT check registry in verified (ADR 0004)" do
    solver = Augure::SmtProcess.find_solver
    with_solver = solver ? {} : {skip: "no SMT solver on PATH (apt install z3)"}

    # a pack whose declared payload carries an embedded NUL in a concrete slot
    def nul_pack
      Augure::Pack.load_hash(
        "technique" => "aa_embnul", "author" => "spec", "source" => "spec",
        "rules" => [{"id" => "app_aa_embnul", "head" => %w[applicable aa_embnul],
                     "conditions" => [%w[fact vuln sof]]}],
        "kb" => [{"id" => "e1", "technique" => "aa_embnul", "description" => "x", "success_rate" => 0.5}],
        "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
        "priors" => [5, 5],
        "build" => {"technique" => "aa_embnul", "properties" => ["embedded_nul"],
                    "layout" => [["chain", "gadget:pop_rdi_ret", "const:0"]]}
      )
    end

    it "marks every check arithmetic-only when no solver is given, never proven" do
      result = described_class.analyze(facts: facts_text)
      statuses = result[:verified].values.flat_map { |v| v[:checks].values.map { |c| c[:status] } }
      expect(statuses).not_to be_empty
      expect(statuses).to all(eq(:"arithmetic-only"))
      expect(statuses).not_to include(:proven)
    end

    it "proves payload_fits with a real solver", **with_solver do
      result = described_class.analyze(facts: facts_text, solver: solver)
      expect(result[:verified]["ret2plt"][:checks]["payload_fits"]).to include(status: :proven, feasible: true)
    end

    it "backs the nul_free flip with a QF_BV refutation under a solver", **with_solver do
      facts = "vuln(\"sof\").\nsink(\"strcpy\").\n"
      result = described_class.analyze(facts: facts, packs: [nul_pack], buildable: [], solver: solver)
      nul = result[:verified]["aa_embnul"][:checks]["nul_free"]
      expect(nul).to include(kind: "nul_free", status: :refuted, feasible: false)
      expect(result[:buildability]["aa_embnul"][:buildable]).to be(false)
    end

    it "runs no nul_free check when the sink does not stop at NUL" do
      facts = "vuln(\"sof\").\nsink(\"read\").\n"
      result = described_class.analyze(facts: facts, packs: [nul_pack], buildable: [], solver: solver)
      expect(result[:verified]["aa_embnul"][:checks]).not_to have_key("nul_free")
      expect(result[:buildability]["aa_embnul"][:buildable]).to be(true)
    end

    it ":auto discovers an installed solver and proves, or stays arithmetic-only when none" do
      result = described_class.analyze(facts: facts_text, solver: :auto)
      status = result[:verified]["ret2plt"][:checks]["payload_fits"][:status]
      expect(status).to eq(solver ? :proven : :"arithmetic-only")
    end
  end

  describe "CTF corpus smoke (selection parity)" do
    it "ranks the documented technique first on all 24 targets (deterministic)" do
      corpus = JSON.parse(File.read(File.join(__dir__, "../../lib/augure/ctf_corpus.json")))
      corpus["suites"].values.flatten.each do |entry|
        result = described_class.analyze(facts: entry["facts"])
        expect(result[:ranking].first).to eq(entry["selected"]),
          "#{entry["suite"]}/#{entry["name"]}: #{result[:ranking].inspect}"
      end
    end
  end
end
