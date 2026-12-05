# frozen_string_literal: true

require "open3"
require "timeout"

module Augure
  # The SMT solver backends behind one small adapter interface.
  #
  # An adapter is any object that answers
  #
  #   #name                      -> String   a short label (z3, bitwuzla...)
  #   #available?                -> bool     can it run here, right now?
  #   #solve(smt_text, timeout:) -> :sat | :unsat | :unknown
  #
  # and #solve never raises: a missing binary, a timeout or an answer it
  # cannot read is :unknown (a verification failure must be visible, not
  # fatal). Augure ships process adapters for z3, bitwuzla and cvc5 plus a
  # generic one for any other binary that reads SMT-LIB v2 on stdin; a
  # consumer plugs another backend by registering an adapter or by passing
  # an instance wherever a `solver:` is taken.
  #
  # Selection is by name, path or instance (the `solver:` parameter, the
  # CLI's --solver) and, for :auto, by the AUGURE_SOLVER environment
  # variable. Nothing here runs a solver unless the consumer asked for one.
  #
  # What is validated: this interface and its selection logic, without any
  # solver binary (spec/augure/solvers_spec.rb). What is validated per
  # solver: only what the host actually has installed; the specs skip, and
  # never pass, for a solver that is absent.
  module Solvers
    ENV_VAR = "AUGURE_SOLVER"
    REFERENCE = %w[z3 bitwuzla cvc5].freeze

    # Shared behaviour of the subprocess adapters. A subclass declares only
    # its NAME and the ARGS that make the binary read SMT-LIB v2 on stdin.
    class ProcessAdapter
      NAME = nil
      ARGS = [].freeze

      attr_reader :binary

      def initialize(binary = nil)
        @binary = (binary || self.class::NAME).to_s
      end

      def name
        self.class::NAME || File.basename(binary)
      end

      def argv
        [binary, *self.class::ARGS]
      end

      # True when the binary is an existing executable path, or a bare name
      # found on PATH.
      def available?
        return false if binary.empty?
        return File.executable?(binary) if binary.include?(File::SEPARATOR)

        ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |dir|
          File.executable?(File.join(dir, binary))
        end
      end

      def solve(smt_text, timeout: 10)
        out = nil
        ok = false
        Open3.popen3(*argv) do |stdin, stdout, _stderr, waiter|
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
        ok ? parse(out) : :unknown
      rescue
        :unknown
      end

      # The first line that is exactly a verdict wins; banners and error
      # text (even text that mentions "unsat core") are never read as one.
      def parse(stdout)
        verdict = stdout.to_s.each_line.map(&:strip).find { |l| %w[sat unsat].include?(l) }
        verdict&.to_sym || :unknown
      end

      private

      def kill_quietly(waiter)
        Process.kill("KILL", waiter.pid)
      rescue
        nil
      end
    end

    class Z3 < ProcessAdapter
      NAME = "z3"
      ARGS = %w[-in].freeze
    end

    class Bitwuzla < ProcessAdapter
      NAME = "bitwuzla"
      ARGS = [].freeze
    end

    class Cvc5 < ProcessAdapter
      NAME = "cvc5"
      ARGS = %w[--lang=smt2 -].freeze
    end

    # Any other binary: run as-is, SMT-LIB v2 on stdin.
    class Generic < ProcessAdapter
    end

    @registry = {"z3" => Z3, "bitwuzla" => Bitwuzla, "cvc5" => Cvc5}

    class << self
      # The registered adapter classes by name (a copy).
      def registry
        @registry.dup
      end

      # Plug a backend under +name+. +adapter_class+ is instantiated with
      # the binary (String) the consumer selected, or with no argument when
      # the name alone was given; it must answer the adapter interface.
      def register(name, adapter_class)
        @registry[name.to_s] = adapter_class
      end

      def unregister(name)
        @registry.delete(name.to_s)
      end

      # Turn a `solver:` value into an adapter, or nil for "no solver".
      #   nil / ""        -> nil (the arithmetic-only path)
      #   adapter object  -> itself (anything answering #solve and #available?)
      #   :auto           -> the first available of AUGURE_SOLVER, z3, bitwuzla, cvc5
      #   "z3", :cvc5     -> the registered adapter for that name
      #   "/opt/bin/z3"   -> the adapter registered for the basename, aimed at that path
      #   any other string-> a Generic adapter on that binary
      def resolve(spec)
        return nil if spec.nil? || spec.to_s.empty?
        return spec if adapter?(spec)
        return find_available if spec == :auto

        by_name(spec.to_s)
      end

      # The first available adapter among the AUGURE_SOLVER choice (if set)
      # and the reference solvers; nil when none is installed.
      def find_available(candidates = REFERENCE)
        preferred = ENV.fetch(ENV_VAR, "").strip
        ([preferred] + candidates).reject(&:empty?).each do |c|
          adapter = by_name(c)
          return adapter if adapter.available?
        end
        nil
      end

      def adapter?(obj)
        obj.respond_to?(:solve) && obj.respond_to?(:available?)
      end

      private

      def by_name(str)
        base = File.basename(str)
        # exact registered name first; a versioned binary (z3-4.8.12,
        # cvc5-Linux-x86_64) is recognised by its reference prefix
        klass = @registry[base] || @registry[REFERENCE.find { |n| base.start_with?(n) }]
        klass ? klass.new(str) : Generic.new(str)
      end
    end
  end
end
