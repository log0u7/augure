# frozen_string_literal: true

module Augure
  # The shared constraint language: a small, serializable vocabulary of
  # numerical and byte preconditions that a pack or a decision can declare
  # and that compiles to SMT-LIB. This is the Augure <-> Lictor contract
  # (docs/reference.md, "Constraint language"; CONTRACT-constraints.md):
  # Augure emits and checks these; Lictor's decision@2 reuses the exact
  # same shape so a precondition travels from the decision layer to the
  # builder without translation.
  #
  # A constraint is a plain Hash keyed by "kind". Byte/address kinds use
  # QF_BV (64-bit bitvectors); the pure size kind stays QF_LIA. Every kind
  # names the precondition as the formula that HOLDS, so the query is
  # satisfiable iff the precondition can hold:
  #
  #   nul_free     no 0x00 byte in the low WIDTH bytes of a slot word
  #   badchars     none of a forbidden byte set in the low WIDTH bytes
  #   alignment    addr % modulus == 0
  #   width_fit    value fits in BYTES bytes (a partial overwrite)
  #   offset_arith target == base + k, base a symbolic leaked bitvector
  #   length_fit   payload length <= buffer
  #
  # The registry maps the solver's answer to an HONEST status:
  #
  #   :proven            a solver returned sat  (the precondition holds)
  #   :refuted           a solver returned unsat (it cannot hold)
  #   :unknown           solver present but timed out / answered garbage,
  #                      OR no solver and the value is symbolic
  #   :"arithmetic-only" no solver; decided by the Ruby fast path only
  #
  # A solver verdict is decisive only about a CONCRETE value; on a symbolic
  # value `sat` is :unknown, and offset_arith without base_align never
  # reaches the solver (trivially satisfiable). Nothing is ever reported
  # :proven without a solver actually returning a verdict. The fast path can agree with the solver, but it never borrows
  # its name.
  module Constraints
    KINDS = %w[nul_free badchars alignment width_fit offset_arith length_fit].freeze

    module_function

    # Normalize and validate one constraint Hash (string or symbol keys),
    # returning a frozen Hash with string keys. Raises Augure::Error on a
    # kind or field outside the vocabulary: a malformed precondition fails
    # loudly, like a malformed fact.
    def normalize(raw)
      h = raw.transform_keys(&:to_s)
      kind = h["kind"]
      raise Error, "constraint: unknown kind #{kind.inspect} (one of #{KINDS.inspect})" unless KINDS.include?(kind)

      send(:"normalize_#{kind}", h).merge("kind" => kind).freeze
    end

    def normalize_nul_free(h)
      {"slot" => h["slot"], "word" => int_or_nil(h["word"]), "width" => width_of(h)}
    end

    def normalize_badchars(h)
      bytes = Array(h["bytes"]).map { |b| Integer(b) & 0xff }
      raise Error, "badchars: needs a non-empty bytes set" if bytes.empty?

      {"slot" => h["slot"], "bytes" => bytes, "word" => int_or_nil(h["word"]), "width" => width_of(h)}
    end

    def normalize_alignment(h)
      modulus = Integer(h["modulus"])
      raise Error, "alignment: modulus must be > 0" unless modulus.positive?

      {"addr" => int_or_nil(h["addr"]), "modulus" => modulus}
    end

    def normalize_width_fit(h)
      bytes = Integer(h["bytes"])
      raise Error, "width_fit: bytes must be in 1..8" unless bytes.between?(1, 8)

      {"value" => int_or_nil(h["value"]), "bytes" => bytes}
    end

    def normalize_offset_arith(h)
      raise Error, "offset_arith: target is mandatory (the known address)" if h["target"].nil?

      {"target" => Integer(h["target"]), "k" => Integer(h["k"] || 0), "base_align" => int_or_nil(h["base_align"])}
    end

    def normalize_length_fit(h)
      raise Error, "length_fit: buffer is mandatory" if h["buffer"].nil?

      {"length" => int_or_nil(h["length"]), "buffer" => Integer(h["buffer"])}
    end

    def width_of(h)
      w = h["width"].nil? ? 8 : Integer(h["width"])
      raise Error, "width must be in 1..8 bytes" unless w.between?(1, 8)

      w
    end

    def int_or_nil(v)
      v.nil? ? nil : Integer(v)
    end

    # The SMT-LIB text for a constraint (text-in half of the boundary).
    def to_smt(c)
      c = normalize(c) unless c.frozen?
      case c["kind"]
      when "nul_free" then Verifier.nul_free_smtlib(word: c["word"], width: c["width"])
      when "badchars" then Verifier.badchars_smtlib(bad: c["bytes"], word: c["word"], width: c["width"])
      when "alignment" then Verifier.alignment_smtlib(addr: c["addr"], modulus: c["modulus"])
      when "width_fit" then Verifier.width_fit_smtlib(value: c["value"], bytes: c["bytes"])
      when "offset_arith" then Verifier.offset_arith_smtlib(target: c["target"], k: c["k"], base_align: c["base_align"])
      when "length_fit" then Verifier.length_fit_smtlib(buffer: c["buffer"], length: c["length"])
      end
    end

    # The Ruby fast-path verdict: true/false for concrete values, nil when
    # a value is symbolic (the arithmetic path cannot decide it).
    def arithmetic(c)
      c = normalize(c) unless c.frozen?
      case c["kind"]
      when "nul_free" then Verifier.nul_free?(word: c["word"], width: c["width"])
      when "badchars" then Verifier.badchars_ok?(word: c["word"], bad: c["bytes"], width: c["width"])
      when "alignment" then Verifier.aligned?(addr: c["addr"], modulus: c["modulus"])
      when "width_fit" then Verifier.width_fits?(value: c["value"], bytes: c["bytes"])
      when "offset_arith" then Verifier.offset_feasible?(target: c["target"], k: c["k"], base_align: c["base_align"])
      when "length_fit" then Verifier.length_fits?(length: c["length"], buffer: c["buffer"])
      end
    end

    # Run one constraint through the registry and return the honest result:
    #
    #   {kind:, status:, feasible:}
    #
    # feasible is the boolean verdict a consumer acts on (buildability,
    # candidate selection); status is the honesty label above. feasible is
    # nil exactly when status is :unknown.
    #
    # @param solver [String, nil] a solver binary/path, or nil for the
    #   arithmetic-only fast path. The pipeline never spawns a solver the
    #   consumer did not ask for.
    def check(raw, solver: nil, timeout: 10)
      c = normalize(raw)
      if solver && SmtProcess.available?(solver) && !trivially_satisfiable?(c)
        label(c, SmtProcess.solve(to_smt(c), solver: solver, timeout: timeout))
      else
        verdict = arithmetic(c)
        verdict.nil? ? result(c, :unknown, nil) : result(c, :"arithmetic-only", verdict)
      end
    end

    # True when a value the constraint is ABOUT is symbolic (nil): the
    # query then asks "can SOME assignment satisfy this", not "does this
    # value". Only a concrete value makes a solver verdict decisive about
    # that value (CONTRACT-constraints.md section 4, honesty rule 4).
    def symbolic?(raw)
      c = raw.frozen? ? raw : normalize(raw)
      case c["kind"]
      when "nul_free", "badchars" then c["word"].nil?
      when "alignment" then c["addr"].nil?
      when "width_fit" then c["value"].nil?
      when "length_fit" then c["length"].nil?
      else false
      end
    end

    # offset_arith without base_align is satisfiable for ANY target (a
    # symbolic base absorbs the offset), so a solver `sat` proves nothing
    # about alignment: it is decided by the fast path, never :proven
    # (CONTRACT-constraints.md section 4, honesty rule 5).
    def trivially_satisfiable?(raw)
      c = raw.frozen? ? raw : normalize(raw)
      c["kind"] == "offset_arith" && c["base_align"].nil?
    end

    # Map a solver verdict (:sat / :unsat / anything else) to the honest
    # result for constraint +raw+. Pure: no solver runs here, so the label
    # logic is testable without one.
    #
    #   concrete value:  sat -> proven, unsat -> refuted
    #   symbolic value:  sat -> unknown (some value works says nothing
    #                    about the value the build will carry),
    #                    unsat -> refuted (NO value can satisfy it, which
    #                    covers every concrete word too)
    def label(raw, verdict)
      c = normalize(raw)
      case verdict
      when :sat then symbolic?(c) ? result(c, :unknown, nil) : result(c, :proven, true)
      when :unsat then result(c, :refuted, false)
      else result(c, :unknown, nil)
      end
    end

    def result(c, status, feasible)
      {kind: c["kind"], status: status, feasible: feasible}
    end
  end
end
