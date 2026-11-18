# frozen_string_literal: true

require "augure"
require "augure/pack_loader"
require "json"

RSpec.describe Augure::Pipeline do
  # The mr15 diag trails contract (2026-11-18): the pack technique outranks
  # the generic buildable draw ON ITS OWN FAMILY. Every lab target's
  # measured fact shape must rank its family specialist first, while the
  # covered families keep their winning technique. The shapes are the
  # diag's measured target.facts (rule-relevant skeleton - the analyzer
  # ignores the address noise; verified skeleton == full facts).
  let(:packs) { Augure::PackLoader.load_dir(File.expand_path("../../packs", __dir__)) }

  def ranking_first(facts)
    described_class.analyze(facts: facts, packs: packs, plan: false)[:ranking].first
  end

  describe "the lab corpus shapes rank their pack specialist first" do
    corpus = JSON.parse(File.read(File.expand_path("../../lib/augure/ctf_corpus.json", __dir__)))
    corpus.fetch("suites").fetch("lab").each do |entry|
      it "ranks #{entry["pack_verdict"]} first on lab/#{entry["name"]}" do
        expect(ranking_first(entry["facts"])).to eq(entry["pack_verdict"]),
          "lab/#{entry["name"]} ranked #{ranking_first(entry["facts"]).inspect}"
      end
    end
  end

  describe "the eval-twin shapes rank their pack specialist first" do
    fixtures = {
      "callme-eval2" => ["callme_eval2", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("fputs").
        plt("read").
        plt("fgets").
        plt("memcpy").
        plt("fflush").
        plt("setvbuf").
        plt("fopen").
        plt("exit").
        plt("fwrite").
        gadget("pop_rdi_rsi_rdx_ret", 4198838).
        gadget("pop_rdx_ret", 4198840).
        vuln("sof").
        libc_present("true").
        allocator("tcache"). // suggested
        got_overwrite_target("true").
        seccomp("false"). // suggested
        fmtstr_read("false"). // suggested
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        has_reg_control("true").
        sym_addr("armed", 4210796).
        sym_addr("fired", 4210800).
        sym_addr("probe", 4198887).
        sym_addr("vault_open", 4199087).
        sym_addr("vault_arm", 4198931).
        sym_addr("vuln_copy", 4198842).
        sym_addr("vault_fire", 4199003).
        sym_addr("pop3_asm", 4198838).
      FACTS
      "orw-eval" => ["orw", <<~FACTS],
        nx("false").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("snprintf").
        plt("read").
        plt("prctl").
        plt("setvbuf").
        plt("fwrite").
        vuln("fmtstr"). // suggested
        libc_present("true").
        got_overwrite_target("true").
        fmtstr_read("true"). // suggested
        remote("true").
        verified("remote").
        leaked_address("buf", 140722428016976).
        sym_addr("install_filter", 4198774).
      FACTS
      "orw-eval2" => ["orw", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("close").
        plt("read").
        plt("memcpy").
        plt("prctl").
        plt("setvbuf").
        plt("fwrite").
        gadget("pop_rdi_ret", 4198790).
        gadget("pop_rsi_ret", 4198792).
        gadget("pop_rdx_ret", 4198794).
        gadget("pop_rax_ret", 4198796).
        gadget("syscall_ret", 4198798).
        vuln("sof").
        vuln("fmtstr"). // suggested
        libc_present("true").
        got_overwrite_target("true").
        fmtstr_read("true"). // suggested
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        has_reg_control("true").
        has_syscall_gadget("true").
        sym_addr("syscall_gadget", 4198798).
        sym_addr("out_buf", 4210816).
        sym_addr("pop_rdi_gadget", 4198790).
        sym_addr("flag_path", 4210760).
        sym_addr("install_filter", 4198801).
        sym_addr("pop_rax_gadget", 4198796).
        sym_addr("pop_rsi_gadget", 4198792).
        sym_addr("vuln_copy", 4199183).
        sym_addr("pop_rdx_gadget", 4198794).
      FACTS
      "uaf_heap" => ["uaf_tcache", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("free").
        plt("__libc_start_main").
        plt("puts").
        plt("printf").
        plt("fputs").
        plt("memset").
        plt("strcspn").
        plt("fgets").
        plt("malloc").
        plt("fflush").
        plt("setvbuf").
        plt("fopen").
        plt("exit").
        plt("fwrite").
        vuln("uaf"). // suggested
        target_function("true").
        libc_present("true").
        allocator("tcache"). // suggested
        got_overwrite_target("true").
        function_pointer_on_heap("true"). // suggested
        remote("true").
        verified("remote").
        win_symbol("win", 4198886).
        sym_addr("stdin", 4210832).
        sym_addr("held", 4210848).
        sym_addr("win", 4198886).
      FACTS
      # mr18-10rep diag: the strcpy twin's realizable head is the generic
      # srop (the lab_srop exploit exists); the sigreturn-frame packs
      # refuse the NUL-intolerant channel (srop_eval2 structurally, the
      # setcontext frame the same way) and got_overwrite has NO exploit
      # and NO build layout - it must not head the family (the fixture
      # moved to the mr18 describe below with the corrected expectation)
      "srop-eval2" => ["srop_eval2", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("strlen").
        plt("read").
        plt("memcpy").
        plt("setvbuf").
        plt("fwrite").
        gadget("sigreturn", 4198762).
        vuln("sof").
        libc_present("true").
        got_overwrite_target("true").
        sigreturn_frame("true").
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        sym_addr("sh_cmd", 4210744).
        sym_addr("vuln_copy", 4198774).
        sym_addr("sigreturn_gadget", 4198758).
      FACTS
      "callme-eval" => ["callme", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("snprintf").
        plt("fputs").
        plt("read").
        plt("fgets").
        plt("memcpy").
        plt("fflush").
        plt("setvbuf").
        plt("fopen").
        plt("exit").
        plt("fwrite").
        gadget("pop_rdi_rsi_rdx_ret", 4198854).
        gadget("pop_rdx_ret", 4198856).
        vuln("sof").
        libc_present("true").
        got_overwrite_target("true").
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        leaked_address("arm", 4198947).
        leaked_address("fire", 4199019).
        leaked_address("open", 4199103).
        leaked_address("pop3", 4198854).
        leaked_address("probe", 4198903).
        has_reg_control("true").
        sym_addr("armed", 4210804).
        sym_addr("fired", 4210808).
        sym_addr("probe", 4198903).
        sym_addr("vault_open", 4199103).
        sym_addr("vault_arm", 4198947).
        sym_addr("vuln_copy", 4198858).
        sym_addr("vault_fire", 4199019).
        sym_addr("pop3_asm", 4198854).
      FACTS
      "ret2plt-eval" => ["ret2plt", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("strlen").
        plt("system").
        plt("snprintf").
        plt("read").
        plt("memcpy").
        plt("setvbuf").
        plt("fwrite").
        gadget("pop_rdi_ret", 4198794).
        vuln("sof").
        libc_present("true").
        allocator("tcache"). // suggested
        got_overwrite_target("true").
        seccomp("false"). // suggested
        fmtstr_read("false"). // suggested
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        leaked_address("system", 140684013356176).
        leaked_address("rdi", 4198790).
        has_reg_control("true").
        sym_addr("pop_rdi_gadget", 4198790).
        sym_addr("arg_cmd", 4210784).
        sym_addr("vuln_copy", 4198799).
      FACTS
      "ret2func-eval2" => ["ret2func", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("strcpy").
        plt("puts").
        plt("strlen").
        plt("fputs").
        plt("read").
        plt("fgets").
        plt("fflush").
        plt("setvbuf").
        plt("fopen").
        plt("exit").
        plt("fwrite").
        vuln_hint("unsafe_func:strcpy").
        vuln("sof").
        target_function("true").
        libc_present("true").
        got_overwrite_target("true").
        remote("true").
        verified("remote").
        win_symbol("win", 4198854).
        vuln_function("vuln_copy").
        sink("strcpy").
        sym_addr("win", 4198854).
        sym_addr("vuln_copy", 4199045).
      FACTS
      "fmtstr-eval" => ["fmtstr_leak", <<~FACTS]
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("printf").
        plt("snprintf").
        plt("fputs").
        plt("fputc").
        plt("read").
        plt("fgets").
        plt("fflush").
        plt("setvbuf").
        plt("fopen").
        plt("exit").
        plt("fwrite").
        vuln("fmtstr").
        target_function("true").
        libc_present("true").
        got_overwrite_target("true").
        fmtstr_read("true").
        fmt_offset("22").
        remote("true").
        verified("remote").
        win_symbol("win", 4198870).
        leaked_address("the_hook", 4210816).
        leaked_address("win", 4198870).
        sym_addr("the_hook", 4210816).
        sym_addr("win", 4198870).
      FACTS
    }.freeze

    fixtures.each do |family, (specialist, facts)|
      it "ranks #{specialist} first on #{family}" do
        expect(ranking_first(facts)).to eq(specialist),
          "#{family} ranked #{ranking_first(facts).inspect}, expected #{specialist}"
      end
    end
  end

  describe "the mr18 diag shapes rank a realizable technique first" do
    # The mr18-10rep diag contract (2026-11-18): got_overwrite held the
    # rank 0 on four families while it has NO exploit in the ronin repos
    # and NO build layout - every run burned attempt 0 on a dead head.
    # The shapes are the pilot's measured target.facts (rep7, trimmed to
    # the rule-relevant skeleton; verified skeleton == full ranking).
    # The heads are the techniques the chain can actually build:
    # setcontext_srop (its own pack), ret2libc (the leak-first chain)
    # and srop (the lab_srop exploit; both sigreturn-frame packs refuse
    # the NUL-intolerant strcpy channel).
    let(:packs) { Augure::PackLoader.load_dir(File.expand_path("../../packs", __dir__)) }

    def ranking_first(facts)
      described_class.analyze(facts: facts, packs: packs, plan: false)[:ranking].first
    end

    fixtures = {
      "setcontext_srop" => ["setcontext_srop", <<~FACTS],
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("memset").
        plt("read").
        plt("setvbuf").
        gadget("pop_rdi_ret", 4198742).
        gadget("pop_rax_ret", 4198744).
        gadget("syscall_ret", 4198746).
        gadget("sigreturn", 4198749).
        vuln("sof").
        libc_present("true").
        allocator("tcache"). // suggested
        got_overwrite_target("true").
        seccomp("false"). // suggested
        sigreturn_frame("true").
        fmtstr_read("false"). // suggested
        remote("true").
        verified("remote").
        vuln_function("vuln").
        sink("read").
        has_reg_control("true").
        has_syscall_gadget("true").
      FACTS
      "ret2libc-eval" => ["ret2libc", <<~FACTS],
        nx("true").
        pie("true").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("snprintf").
        plt("read").
        plt("memcpy").
        plt("setvbuf").
        plt("fwrite").
        gadget("pop_rdi_ret", 4493).
        vuln("sof").
        libc_present("true").
        got_overwrite_target("true").
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        has_reg_control("true").
      FACTS
      "ret2libc-eval2" => ["ret2libc", <<~FACTS],
        nx("true").
        pie("true").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("puts").
        plt("read").
        plt("memcpy").
        plt("setvbuf").
        gadget("pop_rdi_ret", 4461).
        vuln("sof").
        libc_present("true").
        allocator("tcache"). // suggested
        got_overwrite_target("true").
        seccomp("false"). // suggested
        fmtstr_read("false"). // suggested
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("memcpy").
        has_reg_control("true").
      FACTS
      "srop-eval" => ["srop", <<~FACTS]
        nx("true").
        pie("false").
        canary("false").
        relro("partial").
        plt("__libc_start_main").
        plt("strcpy").
        plt("puts").
        plt("strlen").
        plt("snprintf").
        plt("read").
        plt("setvbuf").
        plt("fwrite").
        gadget("sigreturn", 4198794).
        vuln_hint("unsafe_func:strcpy").
        vuln("sof").
        libc_present("true").
        got_overwrite_target("true").
        sigreturn_frame("true").
        remote("true").
        verified("remote").
        vuln_function("vuln_copy").
        sink("strcpy").
        leaked_address("gadget", 4198790).
        leaked_address("sh_cmd", 4210760).
        sym_addr("sh_cmd", 4210760).
        sym_addr("vuln_copy", 4198806).
        sym_addr("sigreturn_gadget", 4198790).
      FACTS
    }.freeze

    fixtures.each do |family, (realizable, facts)|
      it "ranks #{realizable} first on #{family}" do
        expect(ranking_first(facts)).to eq(realizable),
          "#{family} ranked #{ranking_first(facts).inspect}, expected #{realizable}"
      end
    end
  end

  describe "the pack specialist wins the Thompson draw on its own family" do
    # The diag's draw rule: the raised prior makes the specialist the
    # MAJORITY draw among its family's applicable set. The seeded draws
    # are deterministic - no flakiness, the seeds are the contract.
    corpus_lab = JSON.parse(File.read(File.expand_path("../../lib/augure/ctf_corpus.json", __dir__)))
      .fetch("suites").fetch("lab")
    lab_facts = corpus_lab.each_with_object({}) { |e, h| h[e["name"]] = e["facts"] }
    draw_fixtures = {
      "brop" => lab_facts.fetch("brop"),
      "one_gadget" => lab_facts.fetch("one_gadget"),
      "got_partial_overwrite" => lab_facts.fetch("got_partial_overwrite"),
      "ret2vdso" => lab_facts.fetch("ret2vdso"),
      "jop" => lab_facts.fetch("jop")
    }
    # the inline shapes for the packs whose lab corpus entry stays
    # builtin-silent by design (the corpus facts carry only the pack-rule
    # keys, so the full draw competition lives in these fixtures)
    draw_fixtures.merge!(
      "orw" => "nx(\"true\").\npie(\"false\").\ncanary(\"false\").\nrelro(\"partial\").\n" \
        "plt(\"__libc_start_main\").\nplt(\"puts\").\nplt(\"close\").\nplt(\"read\").\n" \
        "plt(\"memcpy\").\nplt(\"prctl\").\nplt(\"setvbuf\").\nplt(\"fwrite\").\n" \
        "gadget(\"pop_rdi_ret\", 4198790).\ngadget(\"pop_rsi_ret\", 4198792).\n" \
        "gadget(\"pop_rdx_ret\", 4198794).\ngadget(\"pop_rax_ret\", 4198796).\n" \
        "gadget(\"syscall_ret\", 4198798).\nvuln(\"sof\").\nlibc_present(\"true\").\n" \
        "got_overwrite_target(\"true\").\nremote(\"true\").\nverified(\"remote\").\n" \
        "vuln_function(\"vuln_copy\").\nsink(\"memcpy\").\nhas_reg_control(\"true\").\n" \
        "has_syscall_gadget(\"true\").\nseccomp(\"true\").\n",
      "uaf_tcache" => "nx(\"true\").\npie(\"false\").\ncanary(\"false\").\nrelro(\"partial\").\n" \
        "plt(\"free\").\nplt(\"__libc_start_main\").\nplt(\"puts\").\nplt(\"malloc\").\n" \
        "plt(\"fgets\").\nplt(\"setvbuf\").\nplt(\"fopen\").\nplt(\"exit\").\n" \
        "vuln(\"uaf\"). // suggested\nlibc_present(\"true\").\nallocator(\"tcache\"). // suggested\n" \
        "got_overwrite_target(\"true\").\nfunction_pointer_on_heap(\"true\"). // suggested\n" \
        "remote(\"true\").\nverified(\"remote\").\nwin_symbol(\"win\", 4198886).\n",
      "callme_eval2" => "nx(\"true\").\npie(\"false\").\ncanary(\"false\").\nrelro(\"partial\").\n" \
        "plt(\"__libc_start_main\").\nplt(\"puts\").\nplt(\"memcpy\").\nplt(\"fflush\").\n" \
        "gadget(\"pop_rdi_rsi_rdx_ret\", 4198838).\nvuln(\"sof\").\nlibc_present(\"true\").\n" \
        "got_overwrite_target(\"true\").\nremote(\"true\").\nverified(\"remote\").\n" \
        "sink(\"memcpy\").\nhas_reg_control(\"true\").\nsym_addr(\"vault_arm\", 4198931).\n",
      "srop_eval2" => "nx(\"true\").\npie(\"false\").\ncanary(\"false\").\nrelro(\"partial\").\n" \
        "plt(\"__libc_start_main\").\nplt(\"strlen\").\nplt(\"read\").\nplt(\"memcpy\").\n" \
        "gadget(\"sigreturn\", 4198762).\nvuln(\"sof\").\nlibc_present(\"true\").\n" \
        "got_overwrite_target(\"true\").\nsigreturn_frame(\"true\").\nremote(\"true\").\n" \
        "verified(\"remote\").\nsink(\"memcpy\").\nsym_addr(\"sh_cmd\", 4210744).\n"
    )

    draw_fixtures.each do |specialist, facts|
      it "draws #{specialist} most often on its own family" do
        wins = 100.times.count do |i|
          described_class.analyze(facts: facts, packs: packs, seed: 5000 + i, plan: false)[:selected] == specialist
        end
        expect(wins).to be > 50, "#{specialist} drew #{wins}/100"
      end
    end
  end
end
