# frozen_string_literal: true

require "open3"
require "timeout"

module Augure
  # Thin subprocess boundary to any SMT-LIB solver (z3, bitwuzla, cvc5).
  # Contract: SMT-LIB text in, status atom out. Unknown/timeout = :unknown,
  # never an exception: a verification failure must be visible, not fatal.
  module SmtProcess
    module_function

    REFERENCE_SOLVERS = %w[z3 bitwuzla cvc5].freeze

    # True when +solver+ names a runnable binary (an absolute/relative path
    # that exists and is executable, or a bare name found on PATH).
    def available?(solver)
      return false if solver.nil? || solver.to_s.empty?

      s = solver.to_s
      return File.executable?(s) if s.include?(File::SEPARATOR)

      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |dir|
        File.executable?(File.join(dir, s))
      end
    end

    # The first reference solver present, or nil. The pipeline uses this
    # only when the consumer opts into :auto; it never probes otherwise.
    def find_solver(candidates = REFERENCE_SOLVERS)
      candidates.find { |s| available?(s) }
    end

    def solve(smt_text, solver:, timeout: 10)
      out = nil
      ok = false
      Open3.popen3(*solver_argv(solver)) do |stdin, stdout, _stderr, waiter|
        stdin.write(smt_text)
        stdin.close
        begin
          Timeout.timeout(timeout) do
            out = stdout.read
            ok = waiter.value.success?
          end
        rescue Timeout::Error
          kill_quietly(waiter)
          return :unknown
        end
      end
      parse_status(out) if ok
    rescue
      :unknown
    end

    # Build the argv for a solver so it reads SMT-LIB v2 from stdin. z3 and
    # cvc5 need an explicit flag; bitwuzla (and the shell stubs the specs
    # use) read stdin by default. Keyed on the basename so an absolute path
    # (/usr/bin/z3) is handled too, and an unknown binary is passed as-is.
    def solver_argv(solver)
      base = File.basename(solver.to_s)
      case base
      when /\Az3/ then [solver, "-in"]
      when /\Acvc5/ then [solver, "--lang=smt2", "-"]
      else [solver]
      end
    end

    def parse_status(stdout)
      case stdout
      when /\bunsat\b/ then :unsat
      when /\bsat\b/ then :sat
      else :unknown
      end
    end

    def kill_quietly(waiter)
      Process.kill("KILL", waiter.pid)
    rescue
      nil
    end
  end
end
