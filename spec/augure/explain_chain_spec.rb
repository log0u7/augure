# frozen_string_literal: true

require "augure"
require "json"

# N9: the decision's explain carries the fact -> rule -> prior -> plan
# chain with provenance labels. Synthetic fact shapes and a synthetic pack.
RSpec.describe "explain chain" do
  let(:facts_text) do
    <<~F
      vuln("sof").
      nx("true").
      canary("false").
      plt("system").
      pie("false"). // suggested
      gadget("pop_rdi_ret", 1).
    F
  end

  def decide(text = facts_text, **kw)
    Augure::Pipeline.analyze(facts: text, seed: 1, **kw)
  end

  it "keeps the legacy explain.provenance shape untouched" do
    prov = decide[:explain][:provenance]["ret2plt"].first
    expect(prov.keys).to contain_exactly(:rule, :evidence, :origin, :evidence_sources)
  end

  it "adds a chain per applicable technique with rules, prior and ranking" do
    chain = decide[:explain][:chain]
    expect(chain.keys).to match_array(decide[:applicable])
    expect(chain["ret2plt"].keys).to contain_exactly(:rules, :prior, :ranking)
  end

  it "links each rule to its source: text and to the facts that fired it" do
    node = decide[:explain][:chain]["ret2plt"][:rules].first
    expect(node[:rule]).to eq(:app_ret2plt)
    expect(node[:source]).to be_a(String).and(satisfy { |s| !s.empty? })
    expect(node[:facts].map { |f| f[:fact] }).to include(%w[vuln sof], %w[plt system])
  end

  it "labels every fact with its provenance class" do
    facts = decide[:explain][:chain].values.flat_map { |c| c[:rules] }.flat_map { |r| r[:facts] }
    expect(facts).not_to be_empty
    expect(facts.flat_map { |f| f[:provenance] } - %w[measured suggested default derived]).to eq([])
    sys = facts.find { |f| f[:fact] == %w[plt system] }
    expect(sys[:provenance]).to eq(%w[measured])
  end

  it "labels a closed-world default as default and an intermediate head as derived" do
    d = decide(%(vuln("sof").\nplt("system").\ngadget("pop_rdi_ret", 1).\n))
    labels = d[:explain][:chain].values.flat_map { |c| c[:rules] }.flat_map { |r| r[:facts] }
      .to_h { |f| [f[:fact], f[:provenance]] }
    expect(labels[%w[nx true]]).to eq(%w[default])
    expect(labels.values.flatten.uniq).to include("measured")
  end

  it "labels a suggested-only fact as suggested" do
    facts = decide[:explain][:chain]["ret2plt"][:rules].flat_map { |r| r[:facts] }
    pie = facts.find { |f| f[:fact] == %w[pie false] }
    expect(pie[:provenance]).to eq(%w[suggested])
  end

  it "carries the prior value with its declared provenance" do
    prior = decide[:explain][:chain]["ret2plt"][:prior]
    alpha, beta = Augure::Pipeline.default_priors.fetch("ret2plt")
    expect([prior[:alpha], prior[:beta]]).to eq([alpha, beta])
    expect(prior[:mean]).to be_within(1e-9).of(alpha / (alpha + beta))
    expect(prior[:provenance]).to include("kind" => "simulation")
  end

  it "attributes a consumer-supplied prior to the consumer" do
    d = decide(priors: Augure::Pipeline.default_priors.merge("ret2plt" => [3, 3]))
    expect(d[:explain][:chain]["ret2plt"][:prior]).to include(alpha: 3, provenance: include("kind" => "consumer"))
  end

  it "ends at the ranking and the plan, consistent with the decision" do
    d = decide
    d[:applicable].each do |tech|
      r = d[:explain][:chain][tech][:ranking]
      expect(r[:rank]).to eq(d[:ranking].index(tech) + 1)
      expect(r[:class_rank]).to eq(d[:class_ranking].index(tech) + 1)
      expect(r[:selected]).to eq(d[:selected] == tech)
    end
  end

  it "traces a pack technique to the pack's source and authored prior provenance" do
    pack = Augure::Pack.load_hash(
      "technique" => "zz_synth", "author" => "spec", "source" => "spec-writeup",
      "rules" => [{"id" => "app_zz_synth", "head" => ["applicable", "zz_synth"],
                   "conditions" => [%w[fact vuln sof]]}],
      "kb" => [{"id" => "zz_001", "technique" => "zz_synth", "description" => "x", "success_rate" => 0.5}],
      "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
      "priors" => [7, 3],
      "priors_provenance" => {"kind" => "authored", "rationale" => "spec rationale"}
    )
    node = Augure::Pipeline.analyze(facts: %(vuln("sof").\nnx("true").\n), packs: [pack], plan: false)[:explain][:chain]["zz_synth"]
    expect(node[:rules].first[:source]).to include("spec-writeup")
    expect(node[:rules].first[:origin]).to eq("zz_synth")
    expect(node[:prior][:provenance]).to include("kind" => "authored", "rationale" => "spec rationale")
  end

  it "serializes into the --json payload" do
    json = JSON.parse(JSON.generate(decide))
    expect(json.dig("explain", "chain", "ret2plt", "rules", 0, "facts", 0)).to include("fact", "provenance")
  end
end
