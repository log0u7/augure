# frozen_string_literal: true

require "augure"

# The generic ranking policy (docs/reference.md, "Ranking policy"):
# W2 - with build information, a technique nobody can assemble ranks
# below every buildable one; NUL - a strcpy-family sink is a declared
# build constraint, not a rule exclusion; W4 - a deterministic
# tie-break. Synthetic fact shapes and packs only.
RSpec.describe Augure::Buildability do
  def pack(technique, priors:, build: nil, conditions: [%w[fact vuln sof]])
    data = {
      "technique" => technique, "author" => "spec", "source" => "spec",
      "rules" => [{"id" => "app_#{technique}", "head" => ["applicable", technique], "conditions" => conditions}],
      "kb" => [{"id" => "#{technique}_001", "technique" => technique, "description" => "x", "success_rate" => 0.5}],
      "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
      "priors" => priors
    }
    data["build"] = build.merge("technique" => technique) if build
    Augure::Pack.load_hash(data)
  end

  let(:facts) { %(vuln("sof").\nnx("true").\ngadget("pop_rdi_ret", 1).\n) }
  let(:strong_unbuildable) { pack("zz_strong", priors: [19, 1]) }
  let(:weak_buildable) do
    pack("aa_weak", priors: [2, 18],
      build: {"layout" => [["padding", "measured_offset"], ["chain", "gadget:pop_rdi_ret", "const:1"]]})
  end

  def analyze(**kw)
    Augure::Pipeline.analyze(facts: facts, packs: [strong_unbuildable, weak_buildable], plan: false, **kw)
  end

  describe "W2: buildable before unbuildable" do
    it "keeps the pure prior-mean ranking when the consumer gives no build information" do
      expect(analyze[:ranking].first(2)).to eq(%w[zz_strong aa_weak])
    end

    it "ranks a buildable technique above an unbuildable one whatever the priors" do
      decision = analyze(buildable: [])
      expect(decision[:ranking].index("aa_weak")).to be < decision[:ranking].index("zz_strong")
      expect(decision[:buildability]["zz_strong"]).to include(buildable: false, reason: "no build layout")
      expect(decision[:class_ranking].first).to eq("zz_strong")
    end

    it "selects among the buildable candidates only" do
      20.times do |i|
        expect(analyze(buildable: [], seed: i)[:selected]).not_to eq("zz_strong")
      end
    end

    it "counts the consumer's own layouts as buildable" do
      decision = analyze(buildable: ["zz_strong"])
      expect(decision[:ranking].first).to eq("zz_strong")
    end
  end

  describe "NUL: a strcpy-family sink is a declared build constraint" do
    let(:nul_pack) do
      pack("aa_nul", priors: [10, 10],
        build: {"properties" => ["embedded_nul"], "layout" => [["chain", "gadget:pop_rdi_ret", "const:0"]]})
    end

    it "emits nul_free from the measured sink" do
      f = Augure::Facts.parse(%(sink("strcpy").\n))
      expect(described_class.constraints(f)).to eq("nul_free" => {"because" => ['sink("strcpy")']})
      expect(described_class.constraints(Augure::Facts.parse(%(sink("read").\n)))).to eq({})
    end

    it "keeps the technique applicable but unbuildable under the constraint" do
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [nul_pack],
        plan: false, buildable: [])
      expect(decision[:applicable]).to include("aa_nul")
      expect(decision[:build_constraints]).to have_key("nul_free")
      expect(decision[:buildability]["aa_nul"][:buildable]).to be(false)
      expect(decision[:buildability]["aa_nul"][:reason]).to match(/nul_free/)
    end

    it "builds it when the sink does not stop at NUL" do
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("read").\n), packs: [nul_pack],
        plan: false, buildable: [])
      expect(decision[:buildability]["aa_nul"][:buildable]).to be(true)
    end

    it "refuses an undeclared payload property at load time" do
      expect { pack("aa_bad", priors: [1, 1], build: {"properties" => ["magic"], "layout" => [["padding"]]}) }
        .to raise_error(Augure::PackError, /properties/)
    end
  end

  describe "W4: deterministic tie-break" do
    it "breaks an equal prior mean by fewer unresolved refs, then by name" do
      resolved = pack("bb_resolved", priors: [5, 5],
        build: {"layout" => [["chain", "gadget:pop_rdi_ret"]]})
      missing = pack("aa_missing", priors: [5, 5],
        build: {"layout" => [["chain", "gadget:syscall_ret", "sym:nowhere"]]})
      plain_b = pack("dd_plain", priors: [5, 5])
      plain_a = pack("cc_plain", priors: [5, 5])
      decision = Augure::Pipeline.analyze(facts: facts, packs: [plain_b, missing, plain_a, resolved],
        plan: false, buildable: %w[cc_plain dd_plain])
      tied = decision[:ranking] & %w[aa_missing bb_resolved cc_plain dd_plain]
      expect(tied).to eq(%w[bb_resolved cc_plain dd_plain aa_missing])
      expect(decision[:buildability]["aa_missing"][:unresolved]).to eq(2)
    end
  end
end
