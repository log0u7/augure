# frozen_string_literal: true

require "augure"
require "json"
require "open3"
require "tmpdir"

# C2: the technique CLASS ranking and the BUILDABLE ranking are two
# official, always-present decision fields. Synthetic packs/facts only;
# no benchmark ranking is pinned.
RSpec.describe "class ranking vs buildable ranking" do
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

  let(:strong) { pack("zz_strong", priors: [19, 1]) }
  let(:weak) { pack("aa_weak", priors: [2, 18], build: {"layout" => [["padding", "measured_offset"], %w[qword win]]}) }
  let(:facts) { %(vuln("sof").\nnx("true").\n) }

  def analyze(**kw)
    Augure::Pipeline.analyze(facts: facts, packs: [strong, weak], plan: false, **kw)
  end

  it "always exposes both rankings, with no buildable: list" do
    d = analyze
    expect(d[:class_ranking].first(2)).to eq(%w[zz_strong aa_weak])
    expect(d[:buildable_ranking]).to eq(%w[aa_weak])
  end

  it "keeps the class ranking independent of buildability" do
    expect(analyze(buildable: [])[:class_ranking]).to eq(analyze[:class_ranking])
    expect(analyze(buildable: %w[zz_strong])[:class_ranking]).to eq(analyze[:class_ranking])
  end

  it "restricts the buildable ranking to techniques with a usable layout" do
    expect(analyze(buildable: [])[:buildable_ranking]).to eq(%w[aa_weak])
    expect(analyze(buildable: %w[zz_strong])[:buildable_ranking].first(2)).to eq(%w[zz_strong aa_weak])
  end

  it "drops a technique whose declared property violates a fact constraint from the buildable ranking" do
    nul = pack("aa_nul", priors: [9, 1], build: {"layout" => [%w[qword win]], "properties" => ["embedded_nul"]})
    d = Augure::Pipeline.analyze(facts: facts + %(sink("strcpy").\n), packs: [nul], plan: false)
    expect(d[:class_ranking]).to include("aa_nul")
    expect(d[:buildable_ranking]).not_to include("aa_nul")
  end

  it "leaves the legacy ranking untouched (pure prior mean without buildable:)" do
    expect(analyze[:ranking]).to eq(analyze[:class_ranking])
    expect(analyze(buildable: [])[:ranking].first).to eq("aa_weak")
  end

  it "prints both rankings in the --json payload" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "f.facts")
      File.write(path, %(vuln("sof").\nnx("true").\n))
      out, = Open3.capture2("ruby", "-I", File.join(__dir__, "../../lib"), File.join(__dir__, "../../exe/augure"),
        "analyze", path, "--json")
      json = JSON.parse(out)
      expect(json).to include("class_ranking", "buildable_ranking", "candidates")
    end
  end
end
