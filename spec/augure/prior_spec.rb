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
        remote("true").
        verified("remote").
      FACTS
      # pack-last-wins: the draw table carries jop's OWN pack claim, not
      # the EXTENDED entry that used to shadow it at merge time. The
      # remote anchor rides the measured lab shape (mr15 diag: it also
      # keeps the raised prior off ropemporium/pivot's frozen verdict).
      jop = packs.find { |p| p.technique == "jop" }
      merged = Augure::PackLoader.priors_with(packs, described_class.default_priors)
      expect(merged["jop"]).to eq(jop.priors), "jop must draw its pack priors, got #{merged["jop"].inspect}"
      decision = described_class.analyze(facts: facts, packs: packs, seed: 2000, plan: false)
      expect(decision[:applicable]).to include("jop"), "jop must stay applicable on its own lab shape"
    end
  end
  describe "the eval2 pack priors" do
    it "keeps ret2plt_eval2 neutral: no measured flag beats the walk (mr15 covered 2/10 through the ranking)" do
      pack = Augure::PackLoader.load_file(File.expand_path("../../packs/ret2plt_eval2.yml", __dir__))
      a, b = pack.priors
      mean = a / (a + b).to_f
      expect(mean).to be < 0.75, "ret2plt_eval2 prior mean is #{mean}"
    end
    it "carries the mr15-diag measured claims on srop_eval2 and callme_eval2 (build repro measured, the [10,1] fiction stays retired)" do
      {
        "srop_eval2" => [12, 4],
        "callme_eval2" => [12, 2]
      }.each do |tech, expected|
        pack = Augure::PackLoader.load_file(File.expand_path("../../packs/#{tech}.yml", __dir__))
        expect(pack.priors).to eq(expected.map(&:to_f)), "#{tech} priors are #{pack.priors.inspect}"
      end
    end
  end
end
