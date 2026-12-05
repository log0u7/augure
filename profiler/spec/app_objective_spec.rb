# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"

RSpec.describe AugureProfiler::Profiler do
  describe "#facts, the app_objective fact" do
    it "is emitted once for a binary importing a non-libc application function" do
      bin = ProfilerBinaryBuilder.importing_app_function
      facts = described_class.new(bin).facts.to_s
      expect(facts).to match(/plt\("compute_token"\)/)
      expect(facts.scan('app_objective("true")').size).to eq(1)
    end

    it "is emitted for an imported win-shaped function too" do
      bin = ProfilerBinaryBuilder.importing_win
      facts = described_class.new(bin).facts.to_s
      expect(facts.scan('app_objective("true")').size).to eq(1)
    end

    it "is absent for a binary importing only libc functions" do
      bin = ProfilerBinaryBuilder.local_symbols
      facts = described_class.new(bin).facts.to_s
      expect(facts).to match(/plt\("puts"\)/)
      expect(facts).not_to match(/app_objective/)
    end
  end
end
