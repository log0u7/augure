# frozen_string_literal: true

require "open3"
require "timeout"

module Augure
  # Numerical feasibility checks. The fast path is constant arithmetic in
  # plain Ruby; the same checks emit SMT-LIB v2 text for a real solver via
  # SmtProcess. The formal story survives because both paths run on the same
  # corpus and must agree.
  #
  # Byte and address questions (nul_free, badchars, alignment, width_fit,
  # offset_arith) do not fit integer arithmetic honestly: a 64-bit address
  # is a bitvector, and a "no 0x00 byte" claim is a statement about eight
  # 8-bit lanes, not about an Int. Those emit QF_BV. Only the pure
  # length/size question (length_fit, payload_fits) stays QF_LIA, where it
  # already suffices. See docs/reference.md, "Constraint language".
  module Verifier
    module_function

    WORD_BITS = 64
    MASK64 = (1 << WORD_BITS) - 1

    def payload_fits(buffer_size:, payload_min:)
      (buffer_size >= payload_min) ? :sat : :unsat
    end

    def bad_bytes?(payload:, bad_bytes:)
      payload.any? { |byte| bad_bytes.include?(byte) }
    end

    def rop_chain_feasible?(required_gadgets:, present_gadgets:, payload:, bad_bytes:, stack_size:)
      return false unless (required_gadgets - present_gadgets).empty?
      return false if bad_bytes?(payload: payload, bad_bytes: bad_bytes)
      return false if payload.size > stack_size

      true
    end

    # --- arithmetic fast path for the constraint vocabulary ---------------
    # Each predicate returns true/false for CONCRETE inputs and nil when a
    # value is symbolic (unknown): the arithmetic path cannot decide a
    # symbolic word, so it says so rather than guess. nil propagates to an
    # :unknown status, never a silent false.

    # The low +width+ bytes of +word+, little end first.
    def word_bytes(word, width)
      (0...width).map { |i| (word >> (8 * i)) & 0xff }
    end

    def nul_free?(word:, width: 8)
      return nil if word.nil?

      word_bytes(word, width).none?(&:zero?)
    end

    def badchars_ok?(word:, bad:, width: 8)
      return nil if word.nil?

      bad = bad.to_set
      word_bytes(word, width).none? { |b| bad.include?(b) }
    end

    def aligned?(addr:, modulus:)
      return nil if addr.nil?

      (addr % modulus).zero?
    end

    def width_fits?(value:, bytes:)
      return nil if value.nil?
      return true if bytes >= 8

      value >= 0 && value < (1 << (8 * bytes))
    end

    # base is always symbolic (unknown from a leak); feasibility is whether
    # SOME base yields target == base + k under the optional alignment.
    def offset_feasible?(target:, k:, base_align: nil)
      base = (target - k) & MASK64
      return true if base_align.nil?

      (base % base_align).zero?
    end

    def length_fits?(length:, buffer:)
      return nil if length.nil?

      length <= buffer
    end

    # --- SMT-LIB emission -------------------------------------------------
    # Every emitter states the precondition as the formula that HOLDS; the
    # query is satisfiable iff the precondition can hold (docs/reference.md).
    # A concrete value pins the word, so sat/unsat is a decisive verdict on
    # that exact value; a symbolic value asks "does any assignment satisfy
    # it", a weaker but honest answer.

    # A non-negative 64-bit literal: two's-complement wrap for negatives.
    def bv64(value)
      "(_ bv#{value & MASK64} 64)"
    end

    def byte_lanes(var, width)
      (0...width).map { |i| "((_ extract #{8 * i + 7} #{8 * i}) #{var})" }
    end

    # Join an SMT-LIB query from a logic, declarations and assertion lines,
    # dropping the nils an optional (concrete-only) assert leaves behind.
    def smt(logic, *lines)
      (["(set-logic #{logic})"] + lines.compact + ["(check-sat)"]).join("\n") + "\n"
    end

    def pin(var, value)
      value.nil? ? nil : "(assert (= #{var} #{bv64(value)}))"
    end

    def nul_free_smtlib(word: nil, width: 8)
      lanes = byte_lanes("w", width).map { |lane| "(assert (distinct #{lane} #x00))" }
      smt("QF_BV", "(declare-const w (_ BitVec 64))", pin("w", word), *lanes)
    end

    def badchars_smtlib(bad:, word: nil, width: 8)
      asserts = byte_lanes("w", width).flat_map do |lane|
        bad.map { |b| "(assert (distinct #{lane} (_ bv#{b & 0xff} 8)))" }
      end
      smt("QF_BV", "(declare-const w (_ BitVec 64))", pin("w", word), *asserts)
    end

    def alignment_smtlib(modulus:, addr: nil)
      smt("QF_BV", "(declare-const a (_ BitVec 64))", pin("a", addr),
        "(assert (= (bvurem a #{bv64(modulus)}) (_ bv0 64)))")
    end

    def width_fit_smtlib(bytes:, value: nil)
      bound = (bytes >= 8) ? "(assert true)" : "(assert (bvult v #{bv64(1 << (8 * bytes))}))"
      smt("QF_BV", "(declare-const v (_ BitVec 64))", pin("v", value), bound)
    end

    def offset_arith_smtlib(target:, k:, base_align: nil)
      align = base_align.nil? ? nil : "(assert (= (bvurem base #{bv64(base_align)}) (_ bv0 64)))"
      smt("QF_BV", "(declare-const base (_ BitVec 64))", "(declare-const target (_ BitVec 64))",
        "(assert (= target #{bv64(target)}))", "(assert (= target (bvadd base #{bv64(k)})))", align)
    end

    def length_fit_smtlib(buffer:, length: nil)
      len = length.nil? ? nil : "(assert (= length #{length.to_i}))"
      smt("QF_LIA", "(declare-const length Int)", "(declare-const buffer Int)",
        "(assert (= buffer #{buffer.to_i}))", len, "(assert (<= length buffer))")
    end

    # Kept for back-compat (README, how-to-swap-solver): length_fit with
    # both ends pinned.
    def payload_fits_smtlib(buffer_size, payload_min)
      length_fit_smtlib(buffer: buffer_size, length: payload_min)
    end
  end
end
