# frozen_string_literal: true

require "augure"
require "augure/pack_loader"

# Fact-shape unit tests for the generic technique rules: each scenario
# feeds a synthetic fact base and checks WHICH rules fire (applicability
# and rule provenance). Held-out policy (CONTRIBUTING.md): no scenario
# pins the ranking top-1 of an evaluation target - the ranking is a
# prior-layer outcome, measured on the external corpus (ctf_corpus.json),
# never frozen here.
RSpec.describe "technique rule shapes" do
  let(:packs) { Augure::PackLoader.load_dir(File.expand_path("../../packs", __dir__)) }

  def decide(facts, **kw)
    Augure::Pipeline.analyze(facts: facts, packs: packs, plan: false, **kw)
  end

  def rules_for(decision, technique)
    decision[:explain][:provenance].fetch(technique).map { |p| p[:rule] }
  end

  describe "leak-first ret2libc (PIE + partial RELRO + puts@plt + reg control)" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("true").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("read").
        gadget("pop_rdi_ret", 4493).
        vuln("sof").
      FACTS
    end

    it "fires app_ret2libc_leak_first" do
      expect(rules_for(decide(facts), "ret2libc")).to include(:app_ret2libc_leak_first)
    end

    it "stands app_ret2plt_leak down under partial RELRO" do
      expect(decide(facts)[:applicable]).not_to include("ret2plt_leak")
    end
  end

  describe "pure-PLT leak (PIE + full RELRO + puts@plt + reg control)" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("true").
        relro("full").
        plt("puts").
        gadget("pop_rdi_ret", 4589).
        vuln("sof").
      FACTS
    end

    it "fires app_ret2plt_leak and not the partial-RELRO leak-first rule" do
      decision = decide(facts)
      expect(rules_for(decision, "ret2plt_leak")).to include(:app_ret2plt_leak)
      expect(decision[:explain][:provenance].fetch("ret2libc", []).map { |p| p[:rule] })
        .not_to include(:app_ret2libc_leak_first)
    end
  end

  describe "libc present (statically resolvable system)" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        libc_present("true").
        gadget("pop_rdi_ret", 4239075).
        vuln("sof").
      FACTS
    end

    it "fires app_ret2libc_libc" do
      expect(rules_for(decide(facts), "ret2libc")).to include(:app_ret2libc_libc)
    end
  end

  describe "format string with a read primitive" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("true").
        plt("printf").
        vuln("fmtstr").
        fmtstr_read("true").
      FACTS
    end

    it "makes both the leak and the write applicable" do
      expect(decide(facts)[:applicable]).to include("fmtstr_leak", "fmtstr_write")
    end
  end

  describe "win function behind a canary" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        canary("true").
        target_function("true").
        vuln("sof").
      FACTS
    end

    it "records the canary-aware ret2func sibling" do
      expect(rules_for(decide(facts), "ret2func")).to include(:app_ret2func, :app_ret2func_canary)
    end
  end

  describe "NX off, no canary" do
    let(:facts) do
      <<~FACTS
        nx("false").
        canary("false").
        vuln("sof").
      FACTS
    end

    it "makes shellcode applicable" do
      expect(decide(facts)[:applicable]).to include("shellcode")
    end
  end

  describe "UAF + safe-linked tcache + heap function pointer" do
    let(:facts) do
      <<~FACTS
        vuln("uaf").
        allocator("tcache").
        glibc_minor(36).
        function_pointer_on_heap("true").
      FACTS
    end

    it "fires the safe-linking sibling rule" do
      expect(rules_for(decide(facts), "uaf_tcache")).to include(:app_uaf_tcache_safelink)
    end
  end

  describe "strict seccomp" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        seccomp("true").
        plt("read").
        gadget("pop_rdi_ret", 1).
        gadget("pop_rsi_ret", 2).
        gadget("pop_rdx_ret", 3).
        gadget("pop_rax_ret", 4).
        gadget("syscall_ret", 5).
        vuln("sof").
      FACTS
    end

    it "leaves only orw applicable: execve dies under the filter" do
      expect(decide(facts)[:applicable]).to eq(["orw"])
    end

    it "proposes nothing execve-shaped without the orw pack" do
      expect(Augure::Pipeline.analyze(facts: facts, plan: false)[:applicable]).to be_empty
    end
  end

  describe "seccomp_call (the static seccomp signal)" do
    def seccomp_for(facts)
      Augure::Engine.new(Augure::Facts.parse(facts)).run.derived("seccomp")
    end

    it "derives seccomp from prctl(PR_SET_SECCOMP)" do
      expect(seccomp_for("seccomp_call(\"prctl_set_seccomp\").\n")).to eq([["true"]])
    end

    it "derives seccomp from the seccomp(2) syscall" do
      expect(seccomp_for("seccomp_call(\"seccomp_syscall\").\n")).to eq([["true"]])
    end

    it "does not derive seccomp from a prctl import alone" do
      expect(seccomp_for("plt(\"prctl\").\n")).to be_empty
    end

    it "does not derive seccomp from a benign or undetermined prctl" do
      expect(seccomp_for("plt(\"prctl\").\nseccomp_call(\"prctl_other\").\n")).to be_empty
      expect(seccomp_for("plt(\"prctl\").\nseccomp_call(\"prctl_unresolved\").\n")).to be_empty
    end

    it "rejects an unknown seccomp_call value" do
      expect { Augure::Facts.parse("seccomp_call(\"maybe\").\n") }.to raise_error(Augure::MalformedFact)
    end
  end

  describe "a pop gadget with no chain terminus" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        plt("puts").
        gadget("pop_rdi_ret", 1).
        vuln("sof").
      FACTS
    end

    it "does not propose the generic rop chain" do
      expect(decide(facts)[:applicable]).not_to include("rop")
    end
  end

  describe "sigreturn gadget" do
    let(:facts) do
      <<~FACTS
        nx("true").
        pie("false").
        gadget("sigreturn", 4198774).
        vuln("sof").
      FACTS
    end

    it "makes srop applicable" do
      expect(rules_for(decide(facts), "srop")).to include(:app_srop)
    end

    it "derives the frame and the syscall from the sigreturn gadget" do
      engine = Augure::Engine.new(Augure::Facts.parse(facts)).run
      expect(engine.derived("sigreturn_frame")).to eq([["true"]])
      expect(engine.derived("has_syscall_gadget")).to eq([["true"]])
    end
  end

  # -- P3: corroboration preconditions --
  # A suggested-only vuln fact must not decide routing on its own: it
  # needs measured corroboration. A suggestion flood must be capped.
  describe "P3 corroboration preconditions" do
    let(:measured) do
      <<~FACTS
        nx("true").
        pie("false").
        plt("puts").
        gadget("sigreturn", 4198774).
        vuln("sof").
      FACTS
    end

    it '(b) a bogus suggested vuln("fmtstr") does not make fmtstr techniques applicable' do
      decision = decide(measured, suggest: "vuln(\"fmtstr\").\n", seed: 1)
      expect(decision[:applicable]).not_to include("fmtstr_write", "fmtstr_leak")
      expect(decision[:applicable]).to include("srop")
    end

    it "(b+) the same suggested vuln fires once fmtstr_read is measured" do
      decision = decide(measured + "fmtstr_read(\"true\").\n", suggest: "vuln(\"fmtstr\").\n", seed: 1)
      expect(decision[:applicable]).to include("fmtstr_write")
    end

    it "(c) a flooded suggest decides exactly like the clean suggest" do
      heap = <<~FACTS
        nx("true").
        pie("false").
        plt("free").
        plt("malloc").
        target_function("true").
      FACTS
      clean = decide(heap, suggest: "vuln(\"uaf\").\nallocator(\"tcache\").\nglibc_minor(36).\n", seed: 1)
      flood = decide(heap,
        suggest: "vuln(\"uaf\").\nvuln(\"fmtstr\").\nallocator(\"tcache\").\nglibc_minor(36).\n" +
                 ("vuln(\"fmtstr\").\n" * 798),
        seed: 1)
      expect(flood[:suggest][:accepted]).to eq(4)
      expect(flood[:suggest][:dropped]).to eq(798)
      expect(flood[:applicable]).to eq(clean[:applicable])
      expect(flood[:ranking]).to eq(clean[:ranking])
      expect(flood[:selected]).to eq(clean[:selected])
      expect(flood[:applicable]).not_to include("fmtstr_write", "fmtstr_leak")
    end
  end

  describe "the ROP chain terminus is generic, not a hardcoded name" do
    let(:base) { "nx(\"true\").\nvuln_hint(\"unsafe_func:gets\").\ngadget(\"pop_rdi_ret\", 4198400).\n" }

    it "accepts a libc code-exec sink by name (a general truth, not a target)" do
      %w[system execve execl].each do |name|
        decision = Augure::Pipeline.analyze(facts: base + "plt(\"#{name}\").\n", plan: false)
        expect(decision[:applicable]).to include("rop"), name
      end
    end

    it "accepts any application objective through app_objective, whatever its name" do
      # provenance-agnostic: a public challenge's documented win function
      # and a private target's objective fire the same path.
      %w[print_file callme_one give_flag pwnme].each do |name|
        facts = base + "plt(\"#{name}\").\napp_objective(\"true\").\n"
        decision = Augure::Pipeline.analyze(facts: facts, plan: false)
        expect(decision[:applicable]).to include("rop"), name
      end
    end

    it "does not fire on a non-libc import that is not flagged an objective" do
      %w[filesystem_init my_helper print_file_v2].each do |name|
        decision = Augure::Pipeline.analyze(facts: base + "plt(\"#{name}\").\n", plan: false)
        expect(decision[:applicable]).not_to include("rop"), name
      end
    end
  end
end
