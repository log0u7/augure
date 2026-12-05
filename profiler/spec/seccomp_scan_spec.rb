# frozen_string_literal: true

require "augure-profiler"
require_relative "support/binary_builder"
require "tmpdir"

# C4: the seccomp fact reads the prctl SUBCOMMAND (and the seccomp(2)
# syscall), not the mere presence of a prctl import. Synthetic binaries,
# compiled and never run: the scan reads call sites.
RSpec.describe AugureProfiler::SeccompScan do
  let(:dir) { Dir.mktmpdir("augure_secc_spec") }

  def calls(bin)
    described_class.calls(bin)
  end

  def derived_seccomp(bin)
    facts = AugureProfiler::Profiler.new(bin).facts
    Augure::Engine.new(facts).run.derived("seccomp")
  end

  describe ".calls" do
    it "names PR_SET_NAME as prctl_other (not a filter)" do
      expect(calls(ProfilerBinaryBuilder.prctl_set_name(dir))).to eq(["prctl_other"])
    end

    it "reports a command spilled through a stack local as prctl_unresolved (no memory tracking)" do
      # -O0 stores the command in a frame slot and reloads it: the scan
      # follows registers and immediates only, so it says "unresolved"
      # rather than guess either way
      expect(calls(ProfilerBinaryBuilder.prctl_set_dumpable(dir))).to eq(["prctl_unresolved"])
    end

    it "names prctl(PR_SET_SECCOMP) as prctl_set_seccomp" do
      expect(calls(ProfilerBinaryBuilder.prctl_set_seccomp(dir))).to eq(["prctl_set_seccomp"])
    end

    it "reports a runtime-valued command as prctl_unresolved, never as a filter" do
      expect(calls(ProfilerBinaryBuilder.prctl_runtime_command(dir))).to eq(["prctl_unresolved"])
    end

    it "names syscall(317) through the libc wrapper as seccomp_syscall" do
      expect(calls(ProfilerBinaryBuilder.syscall_seccomp(dir))).to eq(["seccomp_syscall"])
    end

    it "ignores syscall() with another number" do
      expect(calls(ProfilerBinaryBuilder.syscall_getpid(dir))).to eq([])
    end

    it "names an inline syscall instruction with rax=317 as seccomp_syscall" do
      expect(calls(ProfilerBinaryBuilder.inline_seccomp_syscall(dir))).to eq(["seccomp_syscall"])
    end

    it "names an inline prctl syscall (rax=157, rdi=22) as prctl_set_seccomp" do
      expect(calls(ProfilerBinaryBuilder.inline_prctl_seccomp(dir))).to eq(["prctl_set_seccomp"])
    end

    it "finds nothing in a binary with no prctl or seccomp" do
      expect(calls(ProfilerBinaryBuilder.seccomp_free(dir))).to eq([])
    end
  end

  describe "the seccomp fact (Profiler#facts + engine)" do
    it "is NOT derived for prctl(PR_SET_NAME), though prctl is imported" do
      bin = ProfilerBinaryBuilder.prctl_set_name(dir)
      expect(AugureProfiler::Profiler.new(bin).facts.rel("plt").flatten).to include("prctl")
      expect(derived_seccomp(bin)).to be_empty
    end

    it "is NOT derived for an undeterminable prctl command" do
      expect(derived_seccomp(ProfilerBinaryBuilder.prctl_runtime_command(dir))).to be_empty
    end

    it "is derived for prctl(PR_SET_SECCOMP)" do
      expect(derived_seccomp(ProfilerBinaryBuilder.prctl_set_seccomp(dir))).to eq([["true"]])
    end

    it "is derived for the seccomp(2) syscall" do
      expect(derived_seccomp(ProfilerBinaryBuilder.syscall_seccomp(dir))).to eq([["true"]])
    end

    it "is derived for an inline seccomp syscall" do
      expect(derived_seccomp(ProfilerBinaryBuilder.inline_seccomp_syscall(dir))).to eq([["true"]])
    end

    it "is not derived for a binary with no prctl" do
      expect(derived_seccomp(ProfilerBinaryBuilder.seccomp_free(dir))).to be_empty
    end
  end
end
