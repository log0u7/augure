# frozen_string_literal: true

require "json"
require "augure"

# The held-out guard (CONTRIBUTING.md, "Held-out policy"). Augure's
# decision must generalise: nothing an evaluation run measured may be
# baked into the packs, the rules, the priors, the corpus or the specs.
# Each example below names one way a benchmark answer was smuggled in
# during the Nov 2026 contamination and fails if it comes back.
RSpec.describe "contamination guard (held-out policy)" do
  root = File.expand_path("..", __dir__)
  pack_paths = Dir.glob(File.join(root, "packs", "*.{yml,yaml}")).sort
  packs = Augure::PackLoader.load_dir(File.join(root, "packs"))

  # Literal names a rule or a build ref may carry: the generic libc /
  # PLT / loader vocabulary every binary shares...
  generic_names = %w[
    system puts printf fprintf sprintf snprintf read write open openat close
    execve execv execvp execvpe execl execlp execle mprotect mmap setcontext
    gets fgets scanf strcpy strncpy
    strcat stpcpy memcpy memset malloc free calloc realloc prctl exit
    __libc_start_main __stack_chk_fail fflush setvbuf alarm signal
    win binsh one_gadget vdso_syscall
  ]
  # ...plus one name from a documented external corpus still used as a
  # worked build example (ROP Emporium ret2csu, https://ropemporium.com/):
  # no rule keys on it - the decision core recognises an application
  # objective through the generic app_objective fact, not by name.
  external_corpus_names = %w[ret2win]
  allowed = (generic_names + external_corpus_names).to_set

  symbol_relations = %w[plt plt_addr got_addr sym_addr leaked_address win_symbol sink libc_offset]

  literals = lambda do |kind, value|
    next [value] unless kind == :match

    value.split("|").map { |alt| alt.gsub(/[\^$()]/, "") }
  end

  it "ships no pack named after an evaluation target" do
    offenders = pack_paths.map { |p| File.basename(p) }.grep(/eval/i)
    expect(offenders).to be_empty
  end

  it "keys no rule on a literal symbol or stage name outside the generic allowlist" do
    rules = Augure::Rules.all + packs.flat_map(&:rules)
    offenders = rules.flat_map do |rule|
      rule.conditions.filter_map do |cond|
        kind, rel, *rest = cond
        next unless symbol_relations.include?(rel.to_s) && %i[fact not_fact match].include?(kind)

        value = (kind == :match) ? rest[1] : rest[0]
        bad = literals.call(kind, value.to_s).reject { |n| allowed.include?(n) }
        "#{rule.id}: #{cond.inspect}" unless bad.empty?
      end
    end
    expect(offenders).to be_empty, "rules keyed on non-generic literals:\n#{offenders.join("\n")}"
  end

  it "aims no build layout at a target-specific symbol or leak label" do
    offenders = packs.select(&:build).flat_map do |pack|
      layouts = pack.build["variants"] ? pack.build["variants"].map { |v| v["layout"] } : [pack.build["layout"]]
      layouts.flatten.grep(String).filter_map do |ref|
        kind, name = ref.split(":", 2)
        next unless %w[sym leak plt_addr got_addr].include?(kind) && name

        "#{pack.technique}: #{ref}" unless allowed.include?(name.sub(/\+\d+\z/, ""))
      end
    end
    expect(offenders).to be_empty, "layout refs outside the allowlist:\n#{offenders.join("\n")}"
  end

  it "cites no benchmark run, diag trail, oracle or eval twin in packs and library code" do
    marker = /\bmr\d+\b|diag trail|eval twin|eval2/i
    files = pack_paths + Dir.glob(File.join(root, "{lib,profiler/lib}", "**", "*.{rb,json}"))
    offenders = files.flat_map do |path|
      File.readlines(path).each_with_index.filter_map do |line, i|
        # ORACLE in capitals is the eval-oracle citation; the lower-case
        # "oracle" of blind ROP (a crash oracle) is the technique's own word
        "#{path.delete_prefix(root)}:#{i + 1}" if line.match?(marker) || line.include?("ORACLE")
      end
    end
    expect(offenders).to be_empty, "benchmark citations:\n#{offenders.join("\n")}"
  end

  it "names no spec after a benchmark run" do
    offenders = Dir.glob(File.join(root, "{spec,profiler/spec}", "**", "*_spec.rb"))
      .map { |p| File.basename(p) }.grep(/\bmr\d+|_mr\d+|eval|twin/i)
    expect(offenders).to be_empty
  end

  it "keeps evaluation targets out of the external corpus" do
    corpus = JSON.parse(File.read(File.join(root, "lib", "augure", "ctf_corpus.json")))
    names = corpus["suites"].values.flatten.map { |e| "#{e["suite"]}/#{e["name"]}" }
    expect(names.grep(/twin|eval|lab|mr\d/i)).to be_empty
    expect(corpus["suites"].keys).to contain_exactly("ropemporium", "protostar", "pwnable", "phoenix")
  end

  it "gives every prior a provenance (corpus/simulation + source, or authored + rationale)" do
    builtin = (Augure::AG_PRIORS.keys + Augure::EXTENDED_PRIORS.keys).reject { |t| Augure.prior_provenance(t) }
    expect(builtin).to be_empty, "built-in priors without provenance: #{builtin.inspect}"

    unprovenanced = packs.reject(&:priors_provenance).map(&:technique)
    expect(unprovenanced).to be_empty, "pack priors without priors_provenance: #{unprovenanced.inspect}"
  end
end
