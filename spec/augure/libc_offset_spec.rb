# frozen_string_literal: true

require "augure"

# L3: libc_offset(symbol, glibc_minor, offset) is a closed-schema fact
# carrying an offset from an EXTERNAL libc database. Offsets here are
# synthetic examples only: no real target's libc is encoded in a spec.
RSpec.describe "libc_offset fact" do
  let(:text) { %(glibc_minor(36).\nlibc_offset("system", 36, 1000).\nlibc_offset("binsh", 36, 2000).\n) }

  it "parses, round-trips and reads as (symbol, minor, offset) rows" do
    facts = Augure::Facts.parse(text)
    expect(facts.rel("libc_offset")).to eq([["system", 36, 1000], ["binsh", 36, 2000]])
    expect(Augure::Facts.parse(facts.to_s).rel("libc_offset")).to eq(facts.rel("libc_offset"))
  end

  it "is read together with glibc_minor by joining on the minor" do
    facts = Augure::Facts.parse(text + %(libc_offset("system", 31, 999).\n))
    minor = facts.rel("glibc_minor").flatten.first
    offsets = facts.rel("libc_offset").select { |_, m, _| m == minor }.to_h { |sym, _, off| [sym, off] }
    expect(offsets).to eq("system" => 1000, "binsh" => 2000)
  end

  it "enforces arity and integer types" do
    expect { Augure::Facts.parse(%(libc_offset("system", 1000).\n)) }.to raise_error(Augure::MalformedFact, /arity 3/)
    expect { Augure::Facts.parse(%(libc_offset("system", "36", 1000).\n)) }
      .to raise_error(Augure::MalformedFact, /must be a integer/)
  end

  it "refuses a symbol outside the generic libc vocabulary" do
    expect { Augure::Facts.parse(%(libc_offset("custom_win", 36, 1000).\n)) }
      .to raise_error(Augure::MalformedFact, /generic libc vocabulary/)
  end

  it "refuses an out-of-range offset or a negative minor" do
    expect { Augure::Facts.parse(%(libc_offset("system", 36, -1).\n)) }.to raise_error(Augure::MalformedFact, /offset/)
    expect { Augure::Facts.parse(%(libc_offset("system", 36, 999999999999).\n)) }
      .to raise_error(Augure::MalformedFact, /offset/)
    expect { Augure::Facts.parse(%(libc_offset("system", -2, 10).\n)) }.to raise_error(Augure::MalformedFact, /minor/)
  end

  it "never accepts the value from the LLM suggest path (database provenance only)" do
    expect { Augure::Facts.new.add("libc_offset", "system", 36, 1000, source: :suggested) }
      .to raise_error(Augure::MalformedFact, /suggested/)
    expect { Augure::Facts.new.merge_suggested(%(libc_offset("system", 36, 1000).\n), warn: ->(_) {}) }
      .to raise_error(Augure::MalformedFact, /suggested/)
    expect { Augure::Facts.parse(%(libc_offset("system", 36, 1000). // suggested\n)) }
      .to raise_error(Augure::MalformedFact, /suggested/)
  end

  it "records the measured (database) provenance class" do
    facts = Augure::Facts.parse(text)
    expect(facts.measured?("libc_offset", "system", 36, 1000)).to be(true)
  end
end
