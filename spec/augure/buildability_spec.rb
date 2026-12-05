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

  # C3: embedded_nul is derived from the concrete layout slots, per
  # variant, instead of being a blanket declared property.
  describe "NUL derived from the layout, per variant" do
    let(:nul_variant) { ["variant_nul", [["chain", "gadget:pop_rdi_ret", "const:0"]]] }
    let(:clean_variant) { ["variant_clean", [["chain", "gadget:pop_rdi_ret", "const:4702111234474983745"]]] }

    def build_of(*variants, properties: nil)
      b = {"variants" => variants.map { |n, l| {"name" => n, "layout" => l} }}
      b["properties"] = properties if properties
      b
    end

    it "derives nul_free constraints only for the NUL-bearing slots of each variant" do
      derived = described_class.nul_bearing_constraints(build_of(nul_variant, clean_variant))
      expect(derived["variant_clean"]).to eq([])
      expect(derived["variant_nul"]).to eq(
        [Augure::Constraints.normalize("kind" => "nul_free", "slot" => "chain[0]", "word" => 0, "width" => 8)]
      )
    end

    it "marks a pack buildable under a NUL-terminated sink when one variant is NUL-free, with no declaration" do
      p = pack("aa_mixed", priors: [5, 5], build: build_of(nul_variant, clean_variant))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:buildability]["aa_mixed"][:buildable]).to be(true)
    end

    it "is unbuildable only when EVERY variant carries a NUL, even with no declaration" do
      other = ["variant_nul2", [["chain", "const:1094795585"]]]
      p = pack("aa_allnul", priors: [5, 5], build: build_of(nul_variant, other))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:buildability]["aa_allnul"]).to include(buildable: false)
      expect(decision[:buildability]["aa_allnul"][:reason]).to match(/nul_free/)
    end

    it "treats the declared flag as a fallback, not an override, for a variant with concrete words" do
      p = pack("aa_decl", priors: [5, 5], build: build_of(clean_variant, properties: ["embedded_nul"]))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:buildability]["aa_decl"][:buildable]).to be(true)
    end

    it "still honours the declaration for a variant with nothing concrete to derive from" do
      p = pack("aa_blind", priors: [5, 5],
        build: build_of(["only", [["qword", "win"]]], properties: ["embedded_nul"]))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:buildability]["aa_blind"]).to include(buildable: false)
    end

    it "reports the best variant's nul_free check, arithmetic-only without a solver" do
      p = pack("aa_chk", priors: [5, 5], build: build_of(nul_variant, clean_variant))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:verified]["aa_chk"][:checks]["nul_free"])
        .to eq(kind: "nul_free", status: :"arithmetic-only", feasible: true)
    end

    it "reports a refuted-shape check when every variant carries a NUL" do
      p = pack("aa_chk2", priors: [5, 5], build: build_of(nul_variant))
      decision = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [p], plan: false, buildable: [])
      expect(decision[:verified]["aa_chk2"][:checks]["nul_free"]).to include(feasible: false)
    end
  end
end
