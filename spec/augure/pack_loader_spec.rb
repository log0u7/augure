# frozen_string_literal: true

require "augure"
require "augure/pack_loader"

RSpec.describe Augure::PackLoader do
  def priors_pack(overrides = {})
    Augure::Pack.load_hash(
      {
        "technique" => "ret2csu_v2",
        "author" => "claude-code (session test)",
        "source" => "https://example.com/writeup",
        "rules" => [{
          "id" => "app_ret2csu_v2",
          "head" => %w[applicable ret2csu_v2],
          "conditions" => [%w[fact vuln sof], ["match", "gadget", 0, "csu"], %w[fact nx true]]
        }],
        "kb" => [{
          "id" => "ret2csu_v2_001", "technique" => "ret2csu_v2",
          "description" => "csu gadget chain", "chain" => %w[csu_popper csu_mov],
          "unlocks" => %w[libc_base], "success_rate" => 0.75
        }],
        "mcts" => {"requires" => [], "provides" => %w[libc_base], "terminal" => false, "success" => 0.7},
        "priors" => [14, 6]
      }.merge(overrides)
    )
  end

  describe "priors_with (the pack is the specialist)" do
    it "pack priors override the base entry the pack declares (brop-style [10,1] wins over the base)" do
      pack = priors_pack("priors" => [10, 1])
      base = {"ret2csu_v2" => [6.0, 14.0], "ret2libc" => [2.0, 18.0]}
      merged = described_class.priors_with([pack], base)
      expect(merged["ret2csu_v2"]).to eq([10.0, 1.0])
      expect(merged["ret2libc"]).to eq([2.0, 18.0])
    end

    it "layers the KB pseudo-counts over the pack prior (a measurement refines the authored claim)" do
      allow(Augure::KnowledgeBase).to receive(:priors).and_return({"ret2csu_v2" => [7.5, 2.5]})
      pack = priors_pack("priors" => [10, 1])
      base = {"ret2csu_v2" => [16.0, 4.0], "ret2libc" => [2.0, 18.0]}
      merged = described_class.priors_with([pack], base)
      expect(merged["ret2csu_v2"]).to eq([17.5, 3.5])
    end

    it "keeps base entries no pack declares, and adds the pack technique when unknown to the base" do
      pack = priors_pack
      base = {"ret2libc" => [2.0, 18.0]}
      merged = described_class.priors_with([pack], base)
      expect(merged["ret2libc"]).to eq([2.0, 18.0])
      expect(merged["ret2csu_v2"]).to eq([14.0, 6.0])
    end
  end
end
