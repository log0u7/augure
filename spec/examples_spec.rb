# frozen_string_literal: true

require "json"
require "augure"
require "open3"
require "tmpdir"
require "fileutils"

# examples/ must keep working: every example is replayed through the real
# CLI and has to reproduce the decision recorded in examples/examples.json.
RSpec.describe "examples/" do
  root = File.expand_path("..", __dir__)
  manifest = JSON.parse(File.read(File.join(root, "examples", "examples.json")))
  exe = File.join(root, "exe", "augure")

  def facts_body(text)
    text.lines.map(&:strip).reject { |l| l.empty? || l.start_with?("//") }.sort
  end

  manifest["examples"].each do |entry|
    it "#{entry["family"]}: facts in, the recorded decision out" do
      cmd = [exe, "analyze", File.join(root, "examples", entry["facts"]), "--json", "--seed", manifest["seed"].to_s]
      cmd += ["--packs", File.join(root, "packs")] if entry["packs"]
      out, err, status = Open3.capture3(*cmd)
      expect(status.exitstatus).to eq(0), err
      decision = JSON.parse(out)
      expect(decision["schema"]).to eq("augure/decision@1")
      expect(decision["selected"]).to eq(entry["selected"])
      expect(decision["applicable"]).to match_array(entry["applicable"])
    end
  end

  it "indexes every facts file in the manifest and in the README" do
    on_disk = Dir.glob(File.join(root, "examples", "*.facts")).map { |p| File.basename(p) }
    legacy = %w[ret2win.facts split.facts] # the tutorial's inputs, not replayed
    expect(on_disk - legacy).to match_array(manifest["examples"].map { |e| e["facts"] })
    readme = File.read(File.join(root, "examples", "README.md"))
    on_disk.each { |f| expect(readme).to include(f) }
  end

  it "needs the pack layer exactly where the manifest says so" do
    manifest["examples"].select { |e| e["packs"] }.each do |entry|
      facts = File.read(File.join(root, "examples", entry["facts"]))
      bare = Augure::Pipeline.analyze(facts: facts, plan: false)
      expect(bare[:applicable]).not_to include(entry["selected"])
    end
  end

  it "never reuses a corpus target's facts (synthetic inputs only)" do
    corpus = JSON.parse(File.read(File.join(root, "lib", "augure", "ctf_corpus.json")))
    held = corpus["suites"].values.flatten.map { |e| facts_body(e["facts"]) }
    manifest["examples"].each do |entry|
      body = facts_body(File.read(File.join(root, "examples", entry["facts"])))
      expect(held).not_to include(body), "#{entry["facts"]} duplicates a corpus entry"
    end
  end

  it "replays through examples/replay.rb (built-in and pack families)" do
    out, err, status = Open3.capture3(RbConfig.ruby, File.join(root, "examples", "replay.rb"), "--quiet", "rop", "orw")
    expect(status.exitstatus).to eq(0), err + out
    expect(out).to include("2/2 examples reproduce")
  end

  it "fails loudly when a recorded decision no longer holds" do
    Dir.mktmpdir do |dir|
      FileUtils.cp_r(File.join(root, "examples"), dir)
      path = File.join(dir, "examples", "examples.json")
      broken = JSON.parse(File.read(path))
      broken["examples"].find { |e| e["family"] == "rop" }["selected"] = "srop"
      File.write(path, JSON.generate(broken))
      out, _err, status = Open3.capture3(RbConfig.ruby, File.join(root, "examples", "replay.rb"), "--quiet", "--manifest", path, "rop")
      expect(status.exitstatus).to eq(1)
      expect(out).to match(/FAIL\s+rop/)
    end
  end
end
