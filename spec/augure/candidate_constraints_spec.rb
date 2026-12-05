# frozen_string_literal: true

require "augure"

# S1 (CONTRACT-constraints.md, section 6): every decision candidate
# carries an explicit constraints: list of the section-2 objects, so the
# consumer reads preconditions without re-deriving them from facts.
RSpec.describe "candidate constraints" do
  def pack(technique, build: nil)
    data = {
      "technique" => technique, "author" => "spec", "source" => "spec",
      "rules" => [{"id" => "app_#{technique}", "head" => ["applicable", technique],
                   "conditions" => [%w[fact vuln sof]]}],
      "kb" => [{"id" => "#{technique}_001", "technique" => technique, "description" => "x", "success_rate" => 0.5}],
      "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
      "priors" => [5, 5]
    }
    data["build"] = build.merge("technique" => technique) if build
    Augure::Pack.load_hash(data)
  end

  let(:layout) { [["padding", "measured_offset"], ["qword", "const:1"]] }
  let(:declared) do
    [{"kind" => "alignment", "modulus" => 16}, {"kind" => "badchars", "bytes" => [10, 13]}]
  end
  let(:facts) { %(vuln("sof").\nnx("true").\n) }

  def analyze(text = facts, packs:)
    Augure::Pipeline.analyze(facts: text, packs: packs, plan: false, buildable: [])
  end

  def candidate(decision, tech)
    decision[:candidates].find { |c| c[:technique] == tech }
  end

  describe "pack armor" do
    it "accepts declared constraints from the closed vocabulary" do
      p = pack("aa_decl", build: {"layout" => layout, "constraints" => declared})
      expect(p.build["constraints"].map { |c| c["kind"] }).to eq(%w[alignment badchars])
    end

    it "rejects an unknown kind" do
      expect { pack("aa_decl", build: {"layout" => layout, "constraints" => [{"kind" => "teleport"}]}) }
        .to raise_error(Augure::PackError, /constraints.*unknown kind/)
    end

    it "rejects a missing required field" do
      expect { pack("aa_decl", build: {"layout" => layout, "constraints" => [{"kind" => "length_fit", "length" => 4}]}) }
        .to raise_error(Augure::PackError, /constraints.*buffer/)
      expect { pack("aa_decl", build: {"layout" => layout, "constraints" => [{"kind" => "badchars"}]}) }
        .to raise_error(Augure::PackError, /constraints.*bytes/)
    end

    it "rejects a non-list and a non-hash entry" do
      expect { pack("aa_decl", build: {"layout" => layout, "constraints" => "nul_free"}) }
        .to raise_error(Augure::PackError, /constraints/)
      expect { pack("aa_decl", build: {"layout" => layout, "constraints" => ["nul_free"]}) }
        .to raise_error(Augure::PackError, /constraints/)
    end
  end

  describe "decision candidates" do
    it "carries the pack-declared constraints on the candidate" do
      d = analyze(packs: [pack("aa_decl", build: {"layout" => layout, "constraints" => declared})])
      kinds = candidate(d, "aa_decl")[:constraints].map { |c| c["kind"] }
      expect(kinds).to eq(%w[alignment badchars])
    end

    it "merges the fact-derived constraints and de-duplicates" do
      dup = {"kind" => "nul_free", "slot" => nil, "word" => nil, "width" => 8}
      p = pack("aa_decl", build: {"layout" => layout, "constraints" => declared + [dup]})
      d = analyze(facts + %(sink("strcpy").\n), packs: [p])
      kinds = candidate(d, "aa_decl")[:constraints].map { |c| c["kind"] }
      expect(kinds).to eq(%w[alignment badchars nul_free])
    end

    it "gives a pack without declared constraints only the fact-derived ones" do
      d = analyze(facts + %(sink("strcpy").\n), packs: [pack("aa_plain", build: {"layout" => layout})])
      expect(candidate(d, "aa_plain")[:constraints].map { |c| c["kind"] }).to eq(%w[nul_free])
      d = analyze(packs: [pack("aa_plain", build: {"layout" => layout})])
      expect(candidate(d, "aa_plain")[:constraints]).to eq([])
    end

    it "emits section-2 objects that the registry accepts" do
      d = analyze(packs: [pack("aa_decl", build: {"layout" => layout, "constraints" => declared})])
      candidate(d, "aa_decl")[:constraints].each do |c|
        expect(Augure::Constraints.check(c)).to include(kind: c["kind"])
      end
    end

    it "keeps the legacy build_constraints hash" do
      d = analyze(facts + %(sink("strcpy").\n), packs: [pack("aa_plain", build: {"layout" => layout})])
      expect(d[:build_constraints]).to have_key("nul_free")
    end

    it "lists every applicable technique in ranking order" do
      d = analyze(packs: [pack("aa_decl", build: {"layout" => layout})])
      expect(d[:candidates].map { |c| c[:technique] }).to eq(d[:ranking])
    end
  end
end
