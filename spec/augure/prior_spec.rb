# frozen_string_literal: true

require "augure"
require "augure/pack_loader"
RSpec.describe Augure::Pipeline do
  describe ".default_priors" do
    it "gives ret2libc a mean above ret2vdso (it wins the competition on classic targets)" do
      priors = described_class.default_priors
      alpha, beta = priors["ret2libc"]
      mean = alpha / (alpha + beta).to_f
      expect(mean).to be > 0.25, "ret2libc prior mean is #{mean} (alpha=#{alpha}, beta=#{beta})"
    end
    it "keeps ret2vdso below ret2libc so it does not steal wins on classic targets" do
      priors = described_class.default_priors
      mean = ->(tech) { priors[tech][0] / (priors[tech][0] + priors[tech][1]).to_f }
      expect(mean["ret2vdso"]).to be < mean["ret2libc"],
        "ret2vdso prior mean #{mean["ret2vdso"]} must stay below ret2libc #{mean["ret2libc"]}"
    end
    it "carries the MR7 lab techniques with the pilot-calibrated priors" do
      priors = described_class.default_priors
      {
        "jop" => [8, 4],
        "ret2vdso" => [6, 12],
        "ret2partial_overwrite" => [8, 8],
        "setcontext_srop" => [5, 3],
        "one_gadget" => [6, 12],
        "got_partial_overwrite" => [8, 8]
      }.each do |tech, expected|
        expect(priors[tech]).to eq(expected), "#{tech} prior is #{priors[tech].inspect}"
      end
    end
    it "keeps one_gadget below the frozen heap_fastbin verdict it shares targets with" do
      priors = described_class.default_priors
      mean = ->(tech) { priors[tech][0] / (priors[tech][0] + priors[tech][1]).to_f }
      expect(mean["one_gadget"]).to be < mean["heap_fastbin"],
        "one_gadget prior mean #{mean["one_gadget"]} must stay below heap_fastbin #{mean["heap_fastbin"]}"
    end
  end
  describe ".analyze with the lab technique competition" do
    let(:packs) { Augure::PackLoader.load_dir(File.expand_path("../../packs", __dir__)) }
    it "draws jop's priors from its pack on the lab_jop shape (the pack claim beats the base)" do
      facts = <<~FACTS
        nx("true").
        pie("false").
        canary("false").
        vuln("sof").
        target_function("true").
        gadget("pop_rdi_ret", 4198806).
        gadget("xchg_rsp_rax", 4198966).
      FACTS
      # pack-last-wins: the draw table carries jop's OWN pack claim, not
      # the EXTENDED entry that used to shadow it at merge time.
      jop = packs.find { |p| p.technique == "jop" }
      merged = Augure::PackLoader.priors_with(packs, described_class.default_priors)
      expect(merged["jop"]).to eq(jop.priors), "jop must draw its pack priors, got #{merged["jop"].inspect}"
      decision = described_class.analyze(facts: facts, packs: packs, seed: 2000, plan: false)
      expect(decision[:applicable]).to include("jop"), "jop must stay applicable on its own lab shape"
    end
    it "does not let srop_eval2 own every draw on its lab shape (was [10,1] = 0.91)" do
      facts = <<~FACTS
        nx("true").
        pie("false").
        canary("false").
        vuln("sof").
        gadget("sigreturn", 4198500).
        sym_addr("sh_cmd", 4196032).
      FACTS
      draws = 20.times.count do |i|
        described_class.analyze(facts: facts, packs: packs, seed: 3000 + i)[:selected] == "srop_eval2"
      end
      expect(draws).to be < 20, "srop_eval2 drew #{draws}/20 with an unmeasured technique"
    end
  end
  describe "the eval2 pack priors (never measured on the pilot trails)" do
    %w[srop_eval2 ret2plt_eval2 callme_eval2].each do |tech|
      it "keeps #{tech} neutral: no lab exploit exists, the [10,1] claim was false" do
        pack = Augure::PackLoader.load_file(File.expand_path("../../packs/#{tech}.yml", __dir__))
        a, b = pack.priors
        mean = a / (a + b).to_f
        expect(mean).to be < 0.75, "#{tech} prior mean is #{mean}"
      end
    end
  end
end
