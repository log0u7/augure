# frozen_string_literal: true

require "augure"

# observed_outcome("tech","reason"): the typed-failure atom a consumer
# emits after an attempt; it must round-trip through the closed schema.
RSpec.describe "observed_outcome fact" do
  it "parses and round-trips" do
    facts = Augure::Facts.parse(%(observed_outcome("ret2libc","badchar 0x0a truncated the chain").))
    expect(facts.rel("observed_outcome")).to eq([["ret2libc", "badchar 0x0a truncated the chain"]])
    expect(Augure::Facts.parse(facts.to_s).rel("observed_outcome")).to eq(facts.rel("observed_outcome"))
  end

  it "rejects the wrong arity loudly" do
    expect { Augure::Facts.parse(%(observed_outcome("ret2libc").)) }.to raise_error(Augure::Error, /arity|observed_outcome/)
  end

  it "rejects a non-string argument loudly" do
    expect { Augure::Facts.parse(%(observed_outcome("ret2libc", 7).)) }.to raise_error(Augure::Error, /observed_outcome|string/)
  end
end
