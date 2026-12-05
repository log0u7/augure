# frozen_string_literal: true

require "augure-profiler"
require "augure"

RSpec.describe AugureProfiler::Provenance::Trail do
  let(:trail) { described_class.new }

  it "tags a recorded static fact :static and keeps it a measured fact" do
    trail.static("nx", "true")
    expect(trail.provenance_of("nx", "true")).to eq([:static])
    expect(trail.facts.measured?("nx", "true")).to be true
  end

  it "tags an observed fact :observed and keeps it measured (trusted by the engine)" do
    trail.observed("leak_region", "libc")
    expect(trail.provenance_of("leak_region", "libc")).to eq([:observed])
    expect(trail.facts.measured?("leak_region", "libc")).to be true
  end

  it "tags a sanitizer fact :sanitizer, measured, and never :verified on its own" do
    trail.sanitizer("vuln", "uaf")
    expect(trail.provenance_of("vuln", "uaf")).to eq([:sanitizer])
    expect(trail.facts.measured?("vuln", "uaf")).to be true
    expect(trail.verified?("vuln", "uaf")).to be false
    expect(trail.to_s).to include('// prov vuln("uaf") = sanitizer')
  end

  it "derives :verified when a static read and a live observation agree" do
    trail.static("vuln", "sof")
    trail.observed("vuln", "sof")
    expect(trail.verified?("vuln", "sof")).to be true
    expect(trail.provenance_of("vuln", "sof")).to eq(%i[static observed verified])
  end

  it "does not verify a static-only or observed-only fact" do
    trail.static("pie", "false")
    trail.observed("input_max_len", 32)
    expect(trail.verified?("pie", "false")).to be false
    expect(trail.verified?("input_max_len", 32)).to be false
  end

  it "records a tuple once even when two provenance classes land on it" do
    trail.static("vuln", "sof")
    trail.observed("vuln", "sof")
    expect(trail.facts.rel("vuln")).to eq([["sof"]])
  end

  it "keeps a suggested fact the weaker class (not measured)" do
    trail.suggested("remote", "true")
    expect(trail.provenance_of("remote", "true")).to eq([:suggested])
    expect(trail.facts.measured?("remote", "true")).to be_falsey
  end

  describe "from_static" do
    it "tags every fact of a pre-built static store :static" do
      facts = Augure::Facts.new
      facts.add("nx", "true")
      facts.add("vuln", "sof")
      wrapped = described_class.from_static(facts)
      expect(wrapped.provenance_of("nx", "true")).to eq([:static])
      expect(wrapped.provenance_of("vuln", "sof")).to eq([:static])
    end
  end

  describe "serialization" do
    it "emits an auditable `//` provenance trail the strict parser ignores on load" do
      trail.static("vuln", "sof")
      trail.observed("vuln", "sof")
      trail.observed("leak_region", "libc")
      text = trail.to_s

      expect(text).to include("vuln(\"sof\").\n")
      expect(text).to include("// --- provenance trail ---")
      expect(text).to match(%r{// prov vuln\("sof"\) = static,observed,verified})
      expect(text).to match(%r{// prov leak_region\("libc"\) = observed})

      # round-trips through the unmodified Facts parser: the comments are
      # dropped, the facts load, and nothing forges a stronger provenance
      reloaded = Augure::Facts.parse(text)
      expect(reloaded.rel("vuln")).to eq([["sof"]])
      expect(reloaded.rel("leak_region")).to eq([["libc"]])
    end

    it "a hand-edited `// prov ... verified` comment cannot forge provenance" do
      # the loader treats the trail as comments: a hostile marker claiming
      # verification is inert, so it can never open a gate
      hostile = "vuln(\"sof\").\n// prov vuln(\"sof\") = static,observed,verified\n"
      reloaded = Augure::Facts.parse(hostile)
      expect(reloaded.source_of("vuln", "sof")).to eq([:measured])
    end
  end
end
