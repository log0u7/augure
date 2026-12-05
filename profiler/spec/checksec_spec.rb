# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"

RSpec.describe "the profiler checksec facts (the GOT overwrite gate)", :slow do
  it "emits got_overwrite_target true when the GOT is writable (partial RELRO, dynamic)" do
    bin = ProfilerBinaryBuilder.partial_relro
    facts = AugureProfiler::Profiler.new(bin).facts.to_s
    expect(facts).to match(/got_overwrite_target\("true"\)/)
  end

  it "emits got_overwrite_target false when full RELRO seals the GOT" do
    bin = ProfilerBinaryBuilder.full_relro
    facts = AugureProfiler::Profiler.new(bin).facts.to_s
    expect(facts).to match(/got_overwrite_target\("false"\)/)
  end

  it "emits got_overwrite_target false when there is no GOT (static)" do
    bin = ProfilerBinaryBuilder.local_symbols_static
    facts = AugureProfiler::Profiler.new(bin).facts.to_s
    expect(facts).to match(/got_overwrite_target\("false"\)/)
  end
end
