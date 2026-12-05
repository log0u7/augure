# frozen_string_literal: true

require "augure"
require "augure/pack_loader"

# The static uaf_tcache route: the profiler emits malloc/free PLT facts
# but never a vuln("uaf") fact itself. The static rule keys on what the
# profiler measures: malloc + free in the PLT and NO profiled vuln fact
# (the heap packs keep their verdicts where the profiler DID tag
# vuln("heap")). Synthetic fact shapes only (held-out policy).
RSpec.describe "uaf_tcache static rule" do
  let(:packs) { Augure::PackLoader.load_dir(File.expand_path("../../packs", __dir__)) }

  def decide(facts)
    Augure::Pipeline.analyze(facts: facts, packs: packs, plan: false)
  end

  def rules_for(decision, technique)
    decision[:explain][:provenance].fetch(technique).map { |p| p[:rule] }
  end

  shared_examples "fires the static route" do
    it "makes uaf_tcache applicable through the static rule" do
      decision = decide(facts)
      expect(decision[:applicable]).to include("uaf_tcache")
      expect(rules_for(decision, "uaf_tcache")).to include(:app_uaf_tcache_static)
    end
  end

  describe "no-PIE heap menu, win() statically visible" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        plt("free").
        plt("malloc").
        plt("fgets").
        target_function("true").
      FACTS
    end

    include_examples "fires the static route"
  end

  describe "PIE heap menu, nothing announced" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("true").
        plt("free").
        plt("malloc").
        plt("fgets").
      FACTS
    end

    include_examples "fires the static route"
  end

  describe "corpus neighbors the rule must NOT steal" do
    it "tcache_tear stays heap_tcache (the profiler tagged vuln heap)" do
      decision = decide(<<~FACTS)
        nx("true").
        pie("false").
        canary("true").
        relro("full").
        plt("malloc").
        plt("free").
        plt("printf").
        plt("read").
        vuln("heap").
        libc_present("true").
        allocator("tcache").
        glibc_minor(26).
      FACTS
      expect(decision[:applicable]).not_to include("uaf_tcache")
      expect(decision[:ranking].first).to eq("heap_tcache")
    end

    it "old_dayz stays heap_fastbin" do
      decision = decide(<<~FACTS)
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("malloc").
        plt("free").
        plt("printf").
        plt("read").
        vuln("heap").
        libc_present("true").
        allocator("ptmalloc2").
        glibc_minor(23).
      FACTS
      expect(decision[:applicable]).not_to include("uaf_tcache")
      expect(decision[:ranking].first).to eq("heap_fastbin")
    end
  end
end
