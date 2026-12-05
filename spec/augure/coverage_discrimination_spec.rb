# frozen_string_literal: true

require "augure"
require "digest"
require "json"
require "open3"

# N8: where Augure legitimately fails to discriminate, per technique
# family. Measurement only: specced on synthetic inputs, plus a run over
# the shipped external corpus that must leave it byte-identical.
RSpec.describe "Augure::Coverage.discrimination" do
  let(:corpus_path) { File.expand_path("../../lib/augure/ctf_corpus.json", __dir__) }

  describe ".entry_discrimination (pure metric)" do
    def row(truth, ranking, means, evidence, margin: 0.05)
      Augure::Coverage.entry_discrimination({"suite" => "s", "name" => "n", "truth" => truth},
        ranking, means, evidence, margin: margin)
    end

    it "flags an exact prior tie (the order is the name tie-break)" do
      r = row("a", %w[a b], {"a" => 0.5, "b" => 0.5}, {"a" => [%w[x 1]], "b" => [%w[y 1]]})
      expect(r).to include(tied: true, ambiguous: true, correct: true)
    end

    it "flags a gap under the margin as ambiguous but not tied" do
      r = row("a", %w[a b], {"a" => 0.52, "b" => 0.5}, {"a" => [%w[x 1]], "b" => [%w[y 1]]})
      expect(r).to include(tied: false, ambiguous: true)
    end

    it "does not flag a clear gap" do
      r = row("a", %w[a b], {"a" => 0.8, "b" => 0.3}, {"a" => [%w[x 1]], "b" => [%w[y 1]]})
      expect(r).to include(tied: false, ambiguous: false, fact_indistinct: false)
    end

    it "flags a truth whose every evidence fact also supports a rival" do
      r = row("a", %w[a b], {"a" => 0.8, "b" => 0.3}, {"a" => [%w[x 1]], "b" => [%w[x 1], %w[y 1]]})
      expect(r).to include(fact_indistinct: true, fact_indistinct_from: %w[b])
    end

    it "a truth with its own distinguishing fact is not indistinct" do
      r = row("a", %w[a b], {"a" => 0.8, "b" => 0.3}, {"a" => [%w[x 1], %w[z 1]], "b" => [%w[x 1]]})
      expect(r[:fact_indistinct]).to be(false)
    end

    it "a lone applicable technique cannot be ambiguous" do
      r = row("a", %w[a], {"a" => 0.8}, {"a" => [%w[x 1]]})
      expect(r).to include(gap: nil, tied: false, ambiguous: false, fact_indistinct: false)
    end

    it "an empty built-in verdict is silent (the pack layer owns it)" do
      r = Augure::Coverage.entry_discrimination({"truth" => "p", "applicable" => []}, [], {}, {})
      expect(r).to include(silent: true, correct: true, family: "p")
    end

    it "a wrong top-1 is not correct" do
      r = row("b", %w[a b], {"a" => 0.8, "b" => 0.3}, {})
      expect(r[:correct]).to be(false)
    end
  end

  describe ".discrimination over synthetic facts" do
    let(:entry) do
      {"suite" => "spec", "name" => "s1", "truth" => "ret2plt",
       "facts" => %(vuln("sof").\nnx("true").\npie("false").\ncanary("false").\nplt("system").\ngadget("pop_rdi_ret", 1).\n)}
    end

    it "measures a tie when two applicable techniques share a prior" do
      priors = Augure::Pipeline.default_priors.merge("ret2plt" => [10, 10], "rop" => [10, 10])
      out = Augure::Coverage.discrimination([entry], priors: priors)
      expect(out[:families]["ret2plt"]).to include(n: 1, tied: 1, ambiguous: 1)
    end

    it "reports no tie when the priors separate them" do
      priors = Augure::Pipeline.default_priors.merge("ret2plt" => [18, 2], "rop" => [4, 16])
      out = Augure::Coverage.discrimination([entry], priors: priors)
      expect(out[:families]["ret2plt"]).to include(tied: 0, ambiguous: 0, correct: 1)
    end

    it "groups per family and totals them" do
      other = entry.merge("name" => "s2", "truth" => "shellcode",
        "facts" => %(vuln("sof").\nnx("false").\npie("false").\ncanary("false").\n))
      out = Augure::Coverage.discrimination([entry, other])
      expect(out[:families].keys).to contain_exactly("ret2plt", "shellcode")
      expect(out[:total][:n]).to eq(2)
    end

    it "renders a table with a TOTAL line" do
      text = Augure::Coverage.render_discrimination(Augure::Coverage.discrimination([entry]))
      expect(text).to include("family", "ret2plt", "TOTAL")
    end
  end

  describe "over the shipped external corpus" do
    it "measures every entry and leaves the corpus byte-identical" do
      before = Digest::SHA256.file(corpus_path).hexdigest
      corpus = JSON.parse(File.read(corpus_path))
      entries = corpus["suites"].values.flatten
      out = Augure::Coverage.discrimination(entries, priors: corpus.dig("meta", "priors"))
      expect(out[:total][:n]).to eq(entries.size)
      expect(out[:families]).not_to be_empty
      expect(Digest::SHA256.file(corpus_path).hexdigest).to eq(before)
    end

    it "is surfaced by augure-benchmark --families without altering concordance" do
      exe = File.expand_path("../../exe/augure-benchmark", __dir__)
      out, _err, status = Open3.capture3(exe, corpus_path, "--families")
      expect(status.exitstatus).to eq(0)
      expect(out).to include("Top-1 concordance: 33/33", "discrimination coverage per technique family", "TOTAL")
    end
  end
end
