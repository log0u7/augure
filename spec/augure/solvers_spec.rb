# frozen_string_literal: true

require "augure"
require "tmpdir"
require "open3"
require "json"

# The SMT backend abstraction (Augure::Solvers). Everything below validates
# the INTERFACE and the selection logic with no solver binary: shell stubs
# and a fake in-process adapter stand in for a backend. They prove that the
# plumbing routes a verdict; they say nothing about z3, bitwuzla or cvc5.
# The last group runs a real reference solver and skips, with a reason,
# when that solver is not installed.
RSpec.describe Augure::Solvers do
  # An in-process adapter: answers from a script, never starts a process.
  let(:fake_class) do
    Class.new do
      attr_reader :queries

      def initialize(verdicts, available: true)
        @verdicts = verdicts
        @available = available
        @queries = []
      end

      def name = "fake"

      def available? = @available

      def solve(smt_text, timeout: 10)
        @queries << [smt_text, timeout]
        @verdicts.shift || :unknown
      end
    end
  end

  def stub_binary(body)
    path = File.join(Dir.tmpdir, "augure_solvers_#{Process.pid}_#{rand(1 << 32)}.sh")
    File.write(path, "#!/bin/sh\n#{body}\n")
    File.chmod(0o755, path)
    path
  end

  describe "the adapter interface" do
    it "is met by every registered adapter and the generic one" do
      adapters = described_class.registry.values.map(&:new) + [described_class::Generic.new("anything")]
      adapters.each do |a|
        expect(described_class.adapter?(a)).to be(true), a.class.name
        expect(a.name).to be_a(String)
        expect(a).to respond_to(:argv, :parse)
      end
    end

    it "ships z3, bitwuzla and cvc5 as the reference backends" do
      expect(described_class.registry.keys).to include(*described_class::REFERENCE)
    end

    it "builds the stdin invocation each solver needs" do
      expect(described_class::Z3.new.argv).to eq(%w[z3 -in])
      expect(described_class::Bitwuzla.new.argv).to eq(%w[bitwuzla])
      expect(described_class::Cvc5.new.argv).to eq(["cvc5", "--lang=smt2", "-"])
      expect(described_class::Z3.new("/opt/z3/bin/z3").argv).to eq(%w[/opt/z3/bin/z3 -in])
      expect(described_class::Generic.new("/x/mysolver").argv).to eq(%w[/x/mysolver])
    end

    it "reads a verdict only from a line that is exactly one, never from noise" do
      a = described_class::Generic.new("x")
      expect(a.parse("sat\n")).to eq(:sat)
      expect(a.parse("unsat\n")).to eq(:unsat)
      expect(a.parse("success\nunsat\n")).to eq(:unsat)
      expect(a.parse("unknown\n")).to eq(:unknown)
      expect(a.parse("(error \"cannot produce an unsat core\")\n")).to eq(:unknown)
      expect(a.parse("pancakes")).to eq(:unknown)
      expect(a.parse(nil)).to eq(:unknown)
    end

    it "reports a missing binary as unavailable and answers :unknown, never raising" do
      adapter = described_class::Z3.new("/no/such/z3")
      expect(adapter.available?).to be(false)
      expect(adapter.solve("(check-sat)")).to eq(:unknown)
    end
  end

  describe "selection" do
    it "resolves nothing to no solver (the arithmetic-only path)" do
      expect(described_class.resolve(nil)).to be_nil
      expect(described_class.resolve("")).to be_nil
    end

    it "resolves a name, a symbol and a path to the right adapter" do
      expect(described_class.resolve("z3")).to be_a(described_class::Z3)
      expect(described_class.resolve(:bitwuzla)).to be_a(described_class::Bitwuzla)
      expect(described_class.resolve("/usr/local/bin/cvc5")).to be_a(described_class::Cvc5)
      expect(described_class.resolve("/usr/local/bin/cvc5").binary).to eq("/usr/local/bin/cvc5")
      expect(described_class.resolve("z3-4.8.12")).to be_a(described_class::Z3)
    end

    it "runs an unknown binary through the generic adapter" do
      expect(described_class.resolve("/opt/yices-smt2")).to be_a(described_class::Generic)
    end

    it "passes an adapter instance through untouched" do
      fake = fake_class.new([])
      expect(described_class.resolve(fake)).to equal(fake)
    end

    it "lets a consumer register a backend and select it by name" do
      klass = Class.new(described_class::ProcessAdapter) do
        const_set(:NAME, "yices")
        const_set(:ARGS, %w[--smt2].freeze)
      end
      described_class.register("yices", klass)
      expect(described_class.resolve("yices").argv).to eq(%w[yices --smt2])
      expect(described_class.resolve("yices")).to be_a(klass)
    ensure
      described_class.unregister("yices")
    end

    it ":auto honours AUGURE_SOLVER before the reference list, and finds nothing when nothing is there" do
      path = stub_binary("cat > /dev/null; echo sat")
      with_env(described_class::ENV_VAR => path, "PATH" => "/nonexistent") do
        expect(described_class.resolve(:auto).binary).to eq(path)
        expect(Augure::SmtProcess.find_solver).to eq(path)
      end
      with_env(described_class::ENV_VAR => nil, "PATH" => "/nonexistent") do
        expect(described_class.resolve(:auto)).to be_nil
        expect(Augure::SmtProcess.find_solver).to be_nil
      end
    ensure
      File.delete(path) if path
    end

    def with_env(vars)
      saved = vars.keys.to_h { |k| [k, ENV[k]] }
      vars.each { |k, v| ENV[k] = v }
      yield
    ensure
      saved.each { |k, v| ENV[k] = v }
    end
  end

  describe "SmtProcess routes through the adapter" do
    it "solves through a plugged adapter and passes the timeout on" do
      fake = fake_class.new([:sat, :unsat])
      expect(Augure::SmtProcess.solve("(check-sat)", solver: fake, timeout: 3)).to eq(:sat)
      expect(Augure::SmtProcess.solve("(check-sat)", solver: fake)).to eq(:unsat)
      expect(fake.queries.map(&:last)).to eq([3, 10])
    end

    it "answers :unknown for no solver, and when an adapter raises" do
      expect(Augure::SmtProcess.solve("(check-sat)", solver: nil)).to eq(:unknown)
      boom = fake_class.new([])
      allow(boom).to receive(:solve).and_raise("backend exploded")
      expect(Augure::SmtProcess.solve("(check-sat)", solver: boom)).to eq(:unknown)
    end

    it "takes availability from the adapter" do
      expect(Augure::SmtProcess.available?(fake_class.new([], available: true))).to be(true)
      expect(Augure::SmtProcess.available?(fake_class.new([], available: false))).to be(false)
      expect(Augure::SmtProcess.available?("/no/such/solver")).to be(false)
    end

    it "keeps the process boundary: a stub binary answers through the generic adapter" do
      path = stub_binary("cat > /dev/null; echo unsat")
      expect(Augure::SmtProcess.solve("(check-sat)", solver: path)).to eq(:unsat)
      expect(Augure::SmtProcess.solve("(check-sat)", solver: described_class::Generic.new(path))).to eq(:unsat)
    ensure
      File.delete(path) if path
    end
  end

  describe "constraints and pipeline with a pluggable backend (routing, not solver validation)" do
    it "labels a plugged adapter's verdicts through the same honesty table" do
      word_ok = {kind: "nul_free", word: 0x0102030405060708}
      expect(Augure::Constraints.check(word_ok, solver: fake_class.new([:sat]))).to include(status: :proven, feasible: true)
      expect(Augure::Constraints.check(word_ok, solver: fake_class.new([:unsat]))).to include(status: :refuted, feasible: false)
      expect(Augure::Constraints.check(word_ok, solver: fake_class.new([:unknown]))).to include(status: :unknown, feasible: nil)
    end

    it "sends the constraint's SMT-LIB to the adapter" do
      fake = fake_class.new([:sat])
      Augure::Constraints.check({kind: "nul_free", word: 0x0102030405060708}, solver: fake)
      expect(fake.queries.first.first).to include("(check-sat)")
    end

    it "falls back to arithmetic-only, never proven, when the adapter is unavailable" do
      result = Augure::Constraints.check({kind: "nul_free", word: 0x0102030405060708}, solver: fake_class.new([:sat], available: false))
      expect(result).to include(status: :"arithmetic-only", feasible: true)
    end

    it "keeps the arithmetic-only fast path when no solver is selected" do
      result = Augure::Constraints.check({kind: "length_fit", buffer: 256, length: 40})
      expect(result).to include(status: :"arithmetic-only", feasible: true)
    end

    it "accepts an adapter instance as the pipeline's solver" do
      fake = fake_class.new(Array.new(20, :sat))
      facts = File.read(File.expand_path("../../examples/ret2plt.facts", __dir__))
      decision = Augure::Pipeline.analyze(facts: facts, solver: fake, seed: 1)
      expect(decision[:selected]).to eq("ret2plt")
      expect(fake.queries).not_to be_empty
    end
  end

  describe "the CLI selector" do
    it "treats --solver <absent backend> as arithmetic-only, never proven" do
      exe = File.expand_path("../../exe/augure", __dir__)
      facts = File.expand_path("../../examples/ret2plt.facts", __dir__)
      out, err, status = Open3.capture3({"PATH" => "/nonexistent"}, RbConfig.ruby, exe, "analyze", facts, "--solver", "bitwuzla", "--json")
      expect(status.exitstatus).to eq(0), err
      statuses = JSON.parse(out)["verified"].values.flat_map { |v| v["checks"].values.map { |c| c["status"] } }
      expect(statuses).not_to be_empty
      expect(statuses.uniq).to eq(["arithmetic-only"])
    end
  end

  describe "each reference solver, for real (skipped when the binary is absent)" do
    described_class::REFERENCE.each do |name|
      it "#{name}: answers sat and unsat on a bit-vector query" do
        adapter = described_class.resolve(name)
        skip "#{name} is not installed here: the #{name} backend is NOT validated by this run" unless adapter.available?

        sat = Augure::Verifier.nul_free_smtlib(word: 0x0102030405060708, width: 8)
        unsat = Augure::Verifier.nul_free_smtlib(word: 0x0102030405060700, width: 8)
        expect(adapter.solve(sat)).to eq(:sat)
        expect(adapter.solve(unsat)).to eq(:unsat)
      end
    end
  end
end
