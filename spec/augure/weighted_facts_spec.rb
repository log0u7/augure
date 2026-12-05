# frozen_string_literal: true

require "augure"
require "json"

# Weighted facts ("ProbLog light", roadmap N1): an optional per-fact
# confidence in [0, 1] that is metadata on a fact instance and propagates
# multiplicatively into ranking / selection / planning. 1.0 (the default)
# is the multiplicative identity, so an unweighted run is unchanged. A
# confidence is a degree of belief, never a proof.
RSpec.describe "weighted facts" do
  let(:base_text) do
    "vuln(\"sof\").\nnx(\"true\").\npie(\"false\").\ncanary(\"false\").\n" \
      "plt(\"system\").\nrelro(\"none\").\ngadget(\"pop_rdi_ret\", 4198400).\n"
  end

  describe Augure::Facts do
    it "defaults every fact to confidence 1.0 and reports no weights" do
      facts = described_class.parse(base_text)
      expect(facts.confidence_of("plt", "system")).to eq(1.0)
      expect(facts).not_to be_weighted
    end

    it "round-trips an unweighted fact base byte for byte" do
      facts = described_class.parse(base_text)
      expect(facts.to_s).to eq(described_class.parse(base_text).to_s)
      expect(facts.to_s).not_to include("confidence")
      expect(described_class.parse(facts.to_s).to_s).to eq(facts.to_s)
    end

    it "keeps an explicit 1.0 unweighted (no marker emitted)" do
      facts = described_class.new.add("nx", "true", confidence: 1.0)
      expect(facts.to_s).to eq(%(nx("true").\n))
      expect(facts).not_to be_weighted
    end

    it "attaches a confidence through the builder and round-trips it" do
      facts = described_class.new.add("plt", "system", confidence: 0.6).add("nx", "true")
      expect(facts.confidence_of("plt", "system")).to eq(0.6)
      expect(facts.to_s).to include(%(plt("system"). // confidence=0.6))
      again = described_class.parse(facts.to_s)
      expect(again.confidence_of("plt", "system")).to eq(0.6)
      expect(again.confidence_of("nx", "true")).to eq(1.0)
      expect(again.to_s).to eq(facts.to_s)
    end

    it "round-trips a suggested AND weighted fact" do
      facts = described_class.new.add("plt", "system", source: :suggested, confidence: 0.5)
      again = described_class.parse(facts.to_s)
      expect(again.source_of("plt", "system")).to eq([:suggested])
      expect(again.confidence_of("plt", "system")).to eq(0.5)
    end

    it "does not change the schema: the weight is not a predicate or an arity" do
      expect(described_class::SCHEMA["plt"]).to eq(1)
      expect { described_class.parse(%(plt("system", 0.5).\n)) }.to raise_error(Augure::MalformedFact)
    end

    it "rejects a confidence outside [0, 1] loudly" do
      expect { described_class.new.add("nx", "true", confidence: 1.5) }.to raise_error(Augure::MalformedFact, /confidence/)
      expect { described_class.new.add("nx", "true", confidence: -0.1) }.to raise_error(Augure::MalformedFact, /confidence/)
      expect { described_class.new.add("nx", "true", confidence: "high") }.to raise_error(Augure::MalformedFact, /confidence/)
      expect { described_class.parse(%(nx("true"). // confidence=1.5\n)) }.to raise_error(Augure::MalformedFact, /confidence/)
      expect { described_class.parse(%(nx("true"). // confidence=abc\n)) }.to raise_error(Augure::MalformedFact, /confidence/)
    end

    it "keeps the more confident reading on merge" do
      a = described_class.new.add("nx", "true", confidence: 0.4)
      b = described_class.new.add("nx", "true", confidence: 0.7)
      expect(a.merge(b).confidence_of("nx", "true")).to eq(0.7)
      expect(a.merge(described_class.new.add("nx", "true")).confidence_of("nx", "true")).to eq(1.0)
    end

    it "carries a marker through merge_suggested" do
      facts = described_class.new
      facts.merge_suggested(%(plt("system"). // confidence=0.3\n), warn: ->(_) {})
      expect(facts.confidence_of("plt", "system")).to eq(0.3)
      expect(facts.source_of("plt", "system")).to eq([:suggested])
    end
  end

  describe Augure::Engine do
    def confidence_of(text, tech)
      facts = Augure::Facts.parse(text)
      described_class.new(facts).run.confidence(tech)
    end

    it "is 1.0 for an unweighted fact base" do
      expect(confidence_of(base_text, "ret2plt")).to eq(1.0)
    end

    it "composes multiplicatively along one derivation" do
      facts = Augure::Facts.new
      facts.add("vuln", "sof", confidence: 0.5)
      facts.add("nx", "true")
      facts.add("pie", "false")
      facts.add("plt", "system", confidence: 0.4)
      result = described_class.new(facts).run
      expect(result.applicable).to include("ret2plt")
      expect(result.confidence("ret2plt")).to be_within(1e-12).of(0.2)
    end

    it "takes the best derivation when several rules fire the same head" do
      facts = Augure::Facts.parse(base_text)
      weak = Augure::Facts.new
      weak.add("vuln", "sof")
      weak.add("nx", "true")
      weak.add("pie", "false")
      weak.add("plt", "system", confidence: 0.2)
      weak.add("plt", "__libc_start_main", confidence: 0.9)
      result = described_class.new(weak).run
      expect(result.confidence("ret2libc")).to be_within(1e-12).of(0.9)
      expect(facts).not_to be_weighted
    end
  end

  describe Augure::Bandit do
    let(:priors) { {"a" => [10, 10], "b" => [8, 12]} }

    it "weights the prior mean by confidence, identity at 1.0" do
      bandit = described_class.new(priors: priors)
      expect(bandit.weighted_mean("a", 1.0)).to eq(bandit.mean("a"))
      expect(bandit.weighted_mean("a", 0.5)).to eq(bandit.mean("a") * 0.5)
      expect(bandit.weighted_mean("a", 7.0)).to eq(bandit.mean("a"))
      expect(bandit.weighted_mean("a", -1.0)).to eq(0.0)
    end

    it "draws the same selection with no or unit weights" do
      plain = described_class.new(priors: priors, rng: Random.new(7)).select(%w[a b])
      unit = described_class.new(priors: priors, rng: Random.new(7)).select(%w[a b], confidence: {"a" => 1.0})
      expect(unit).to eq(plain)
    end

    it "lets a near-zero confidence lose a draw it would otherwise win" do
      wins = (0...40).count do |seed|
        described_class.new(priors: priors, rng: Random.new(seed)).select(%w[a b], confidence: {"a" => 0.01}) == "a"
      end
      expect(wins).to eq(0)
    end
  end

  describe Augure::Mcts do
    it "plans identically with no weights, an empty hash or unit weights" do
      allowed = %w[shellcode ret2plt fmtstr_leak ret2libc]
      base = described_class.plan(allowed, iterations: 300, seed: 3)
      expect(described_class.plan(allowed, iterations: 300, seed: 3, confidence: {})).to eq(base)
      expect(described_class.plan(allowed, iterations: 300, seed: 3, confidence: {"shellcode" => 1.0})).to eq(base)
    end

    it "steers the first move away from a low-confidence stage" do
      allowed = %w[shellcode ret2plt]
      expect(described_class.plan(allowed, iterations: 400, seed: 1).first).to eq("shellcode")
      weighted = described_class.plan(allowed, iterations: 400, seed: 1, confidence: {"shellcode" => 0.1})
      expect(weighted.first).to eq("ret2plt")
    end
  end

  describe Augure::Pipeline do
    it "omits the confidence field and matches the unweighted decision for unit weights" do
      plain = described_class.analyze(facts: base_text, seed: 1)
      expect(plain).not_to have_key(:confidence)
      unit = Augure::Facts.parse(base_text)
      expect(described_class.analyze(facts: unit, seed: 1)).to eq(plain)
    end

    it "demotes a technique resting on a low-confidence fact and reports it additively" do
      priors = {"rop" => [15, 5], "ret2plt" => [10, 10]}
      plain = described_class.analyze(facts: base_text, seed: 1, plan: false, priors: priors)
      expect(plain[:class_ranking].first).to eq("rop")

      weighted_facts = Augure::Facts.new
      Augure::Facts.parse(base_text).each do |(name, tuple)|
        weighted_facts.add(name, *tuple, confidence: (name == "gadget") ? 0.4 : 1.0)
      end
      weighted = described_class.analyze(facts: weighted_facts, seed: 1, plan: false, priors: priors)

      expect(weighted[:class_ranking]).to eq(%w[ret2plt rop])
      expect(weighted[:confidence]).to eq({"rop" => 0.4})
      expect(weighted[:applicable]).to eq(plain[:applicable])
      # a low confidence never removes or "proves" anything
      expect(weighted[:verified].keys).to eq(plain[:verified].keys)
    end
  end
end
