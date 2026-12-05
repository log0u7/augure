# frozen_string_literal: true

require_relative "solvers"

module Augure
  # Thin subprocess boundary to any SMT-LIB solver (z3, bitwuzla, cvc5).
  # Contract: SMT-LIB text in, status atom out. Unknown/timeout = :unknown,
  # never an exception: a verification failure must be visible, not fatal.
  #
  # The backends live behind the adapter interface of Augure::Solvers; this
  # module is the stable entry point the pipeline and the consumers call.
  # `solver:` takes a name ("z3"), a path, :auto or an adapter instance.
  module SmtProcess
    module_function

    REFERENCE_SOLVERS = Solvers::REFERENCE

    # True when +solver+ resolves to a backend that can run here.
    def available?(solver)
      adapter = Solvers.resolve(solver)
      adapter&.available? == true
    end

    # The first reference solver present (the name, as a String), or nil.
    # The pipeline uses this only when the consumer opts into :auto; it
    # never probes otherwise. AUGURE_SOLVER, when set, is tried first.
    def find_solver(candidates = REFERENCE_SOLVERS)
      Solvers.find_available(candidates)&.binary
    end

    def solve(smt_text, solver:, timeout: 10)
      adapter = Solvers.resolve(solver)
      return :unknown if adapter.nil?

      adapter.solve(smt_text, timeout: timeout)
    rescue
      :unknown
    end

    # The argv a process solver is run with (stdin carries the query).
    def solver_argv(solver)
      Solvers.resolve(solver).argv
    end
  end
end
