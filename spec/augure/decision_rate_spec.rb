# frozen_string_literal: true

require "json"
require "open3"
require "augure"

# The correct-decision rate (docs/decision-rate.md) is a measured number:
# the committed report must be exactly what the code produces on the
# committed corpus, and the metric arithmetic must be right.
RSpec.describe Augure::DecisionRate do
  root = File.expand_path("../..", __dir__)
  corpus_path = File.join(root, "lib", "augure", "ctf_corpus.json")
  let(:corpus) { JSON.parse(File.read(corpus_path)) }
  let(:packs) { Augure::PackLoader.load_dir(File.join(root, "packs")) }

  describe ".wilson" do
    it "gives the textbook interval" do
      lo, hi = described_class.wilson(32, 32)
      expect(lo).to be_within(0.001).of(0.893)
      expect(hi).to eq(1.0)
      lo, hi = described_class.wilson(5, 10)
      expect(lo).to be_within(0.001).of(0.2366)
      expect(hi).to be_within(0.001).of(0.7634)
    end

    it "is empty for an empty sample" do
      expect(described_class.wilson(0, 0)).to eq([nil, nil])
      expect(described_class.rate(0, 0)).to include(rate: nil)
    end
  end

  describe ".measure" do
    let(:result) { described_class.measure(corpus, packs: packs, seeds: 1..3) }

    it "agrees with the benchmark gate: 33/33 top-1 and top-3 with the packs" do
      s = result[:paths]["packs"]
      expect(result[:corpus_entries]).to eq(33)
      expect(s[:top1]).to include(hits: 33, total: 33)
      expect(s[:top3]).to include(hits: 33, total: 33)
    end

    it "keeps the pack-owned entry out of the built-in denominators, never counted correct" do
      s = result[:paths]["builtin"]
      expect(s[:silent]).to eq(["pwnable/orw"])
      expect(s[:decided]).to eq(32)
      expect(s[:top1][:total]).to eq(32)
    end

    it "counts the sampled selection per seed" do
      s = result[:paths]["packs"]
      expect(s[:selected][:total]).to eq(33 * 3)
      expect(s[:selected][:hits]).to be <= s[:selected][:total]
    end

    it "scores a wrong truth as wrong (the metric is not vacuous)" do
      broken = JSON.parse(corpus.to_json)
      broken["suites"]["ropemporium"].first["truth"] = "nonexistent_technique"
      s = described_class.measure(broken, packs: packs, seeds: 1..2)[:paths]["packs"]
      expect(s[:top1][:hits]).to eq(32)
      expect(s[:in_set][:hits]).to eq(32)
      expect(s[:selected][:hits]).to be <= 32 * 2
    end

    it "skips the packs path without packs" do
      expect(described_class.measure(corpus, seeds: 1..1)[:paths].keys).to eq(["builtin"])
    end
  end

  it "keeps docs/decision-rate.md identical to what tools/decision_rate.rb produces" do
    out, err, status = Open3.capture3(RbConfig.ruby, File.join(root, "tools", "decision_rate.rb"), "--check")
    expect(status.exitstatus).to eq(0), "#{err}\n#{out}"
  end

  it "is printed by augure-benchmark --rate without moving the concordance" do
    out, _err, status = Open3.capture3(File.join(root, "exe", "augure-benchmark"), corpus_path, "--rate")
    expect(status.exitstatus).to eq(0)
    expect(out).to include("Top-1 concordance: 33/33")
    expect(out).to include("correct-decision rate")
  end
end
