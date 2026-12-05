# frozen_string_literal: true

require "metasm"

module AugureProfiler
  # V5: broader STATIC sink detection. Every call site that reaches a
  # dangerous libc function through the PLT is found by address (never by
  # a symbol name of the target) and classified by what the argument
  # setup shows. The result is a CANDIDATE, emitted as a vuln_hint with
  # :static provenance - a weaker class than an observation. A sink never
  # claims a vuln: only the dynamic triage (ObservedFacts.triage_crash)
  # may corroborate it into a vuln(...).
  #
  # x86-64 only (the System V register arguments are what the scan
  # reads); other architectures return no candidates rather than a guess.
  module SinkScan
    # label => meaning. The labels deliberately carry no libc function
    # name: the engine matches vuln_hint values by an UNANCHORED regex
    # (the printf|sprintf rule), so a label spelled "...printf" would
    # derive vuln(fmtstr) from a hint. A spec pins that no label derives
    # any vuln.
    LABELS = %w[
      unbounded_copy sized_copy sized_copy_const fd_read fd_read_const
      heap_alloc heap_free format_nonliteral sized_format sized_append
    ].freeze

    # function => [kind, argument index of the length/format]
    UNBOUNDED = %w[gets strcat sprintf vsprintf].freeze
    SIZED = %w[memcpy memmove].freeze
    FD_READ = %w[read].freeze
    # bounded by a length argument that can still be a runtime value
    SIZED_APPEND = %w[strncat].freeze
    SIZED_FORMAT = %w[snprintf vsnprintf].freeze
    HEAP_ALLOC = %w[malloc calloc realloc].freeze
    HEAP_FREE = %w[free].freeze
    # the format argument's position in each printf-family function
    FORMAT_ARG = {
      "printf" => 0, "vprintf" => 0, "fprintf" => 1, "vfprintf" => 1,
      "dprintf" => 1, "syslog" => 1, "snprintf" => 2, "vsnprintf" => 2
    }.freeze

    # The functions whose candidate call sites become sink(NAME) facts
    # (the closed schema's arity-1 string, generic libc names only). The
    # NUL-terminated copies (strcpy/strcat/stpcpy/sprintf) are left out
    # on purpose: the engine turns sink(<those>) into a nul_free build
    # constraint, which a candidate that may not sit on the input path
    # must not impose - they stay with the frame read.
    SINK_FACTS = %w[
      vsprintf strncat memcpy memmove malloc calloc realloc free
      printf vprintf fprintf vfprintf dprintf syslog snprintf vsnprintf
    ].freeze

    # System V argument registers, by position, with their sub-register
    # names (a mov to esi/dil/... sets the same argument).
    ARG_REGS = [
      %w[rdi edi di dil], %w[rsi esi si sil], %w[rdx edx dx dl],
      %w[rcx ecx cx cl], %w[r8 r8d r8w r8b], %w[r9 r9d r9w r9b]
    ].freeze
    GP_FAMILIES = [
      %w[rax eax ax al], %w[rbx ebx bx bl], %w[rcx ecx cx cl], %w[rdx edx dx dl],
      %w[rsi esi si sil], %w[rdi edi di dil]
    ].freeze

    # how far back (instructions) an argument's setup is traced
    TRACE_DEPTH = 24

    module_function

    WATCHED = (UNBOUNDED + SIZED + SIZED_APPEND + FD_READ + HEAP_ALLOC + HEAP_FREE + FORMAT_ARG.keys).freeze

    # [{function:, label:, site:}] for every watched call site, in
    # address order. Empty when the binary has no PLT, is not x86-64, or
    # cannot be decoded.
    def scan(path)
      stubs = StaticOffset.import_stubs(path)
      watched = stubs.slice(*WATCHED).invert
      return [] if watched.empty?

      elf = Metasm::ELF.decode_file(path)
      text = elf.sections.find { |s| s.name == ".text" }
      return [] unless text

      data = StaticOffset.section_data(path, text)
      bytes = data.bytes
      sites = []
      bytes.each_index do |i|
        next unless bytes[i] == 0xe8 && i + 5 <= bytes.size

        target = text.addr + i + 5 + bytes[(i + 1)..(i + 4)].pack("C*").unpack1("l<")
        next unless (fn = watched[target])

        site = text.addr + i
        label = classify(fn, instructions_before(elf, data, text, site))
        sites << {function: fn, label: label, site: site} if label
      end
      sites
    rescue Metasm::ParseError, Metasm::InvalidExeFormat
      []
    end

    # The distinct libc function names to emit as sink(NAME): the call
    # sites whose classification made them a candidate, restricted to
    # SINK_FACTS. A candidate observation, never a vuln.
    def sink_names(path)
      # a constant length is the bounded call, not a candidate
      scan(path).reject { |s| s[:label] == "sized_copy_const" }
        .map { |s| s[:function] }.uniq.select { |f| SINK_FACTS.include?(f) }.sort
    end

    # The distinct labels of a binary, in LABELS order.
    def labels(path)
      found = scan(path).map { |s| s[:label] }
      LABELS.select { |l| found.include?(l) }
    end

    def classify(function, instrs)
      case function
      when *UNBOUNDED then "unbounded_copy"
      when *HEAP_ALLOC then "heap_alloc"
      when *HEAP_FREE then "heap_free"
      when *SIZED
        constant_arg?(instrs, 2) ? "sized_copy_const" : "sized_copy"
      when *SIZED_APPEND
        constant_arg?(instrs, 2) ? nil : "sized_append"
      when *SIZED_FORMAT
        # a non-literal format is the stronger candidate; else the size
        # (argument 1) is a candidate unless it is an immediate
        return "format_nonliteral" if instrs && !literal_arg?(instrs, FORMAT_ARG.fetch(function))

        constant_arg?(instrs, 1) ? nil : "sized_format"
      when *FD_READ
        constant_arg?(instrs, 2) ? "fd_read_const" : "fd_read"
      else
        # a printf-family format: a candidate ONLY when its setup was
        # decoded and is not a literal - an undecodable setup (a stripped
        # binary, a misaligned sweep) claims nothing
        return nil unless instrs

        literal_arg?(instrs, FORMAT_ARG.fetch(function)) ? nil : "format_nonliteral"
      end
    end

    # The decoded instructions of the enclosing function up to (not
    # including) the call site, by a linear sweep from the function's
    # symbol. nil when no symbol encloses the site or the sweep does not
    # land on the call (data in the text, misalignment).
    def instructions_before(elf, data, text, site)
      fn = elf.symbols.find do |s|
        s.type.to_s == "FUNC" && s.value.to_i > 0 && site >= s.value.to_i && site < s.value.to_i + s.size.to_i
      end
      return nil unless fn

      cpu = Metasm::X64.new
      edata = Metasm::EncodedData.new(data)
      edata.ptr = fn.value.to_i - text.addr
      instrs = []
      while text.addr + edata.ptr < site
        di = cpu.decode_instruction(edata, text.addr + edata.ptr)
        return nil unless di

        instrs << di.instruction
      end
      (text.addr + edata.ptr == site) ? instrs.last(TRACE_DEPTH) : nil
    rescue
      nil
    end

    # Is argument +index+ set, at the call, from an immediate? Without
    # decoded instructions it is NOT constant (the candidate, not a
    # claim of safety).
    def constant_arg?(instrs, index)
      return false unless instrs

      source = last_def(instrs, instrs.size, ARG_REGS.fetch(index))
      !source.nil? && immediate?(instrs, source, TRACE_DEPTH)
    end

    # The format argument: an immediate address, or a rip-relative lea
    # (a .rodata literal), possibly through one intermediate register.
    def literal_arg?(instrs, index)
      source = last_def(instrs, instrs.size, ARG_REGS.fetch(index))
      return false unless source

      literal?(instrs, source, TRACE_DEPTH)
    end

    # index of the last instruction before +before+ that writes any of
    # +names+ as its destination (first argument), or nil
    def last_def(instrs, before, names)
      (before - 1).downto(0) do |i|
        ins = instrs[i]
        next if %w[call].include?(ins.opname.to_s)

        dest = ins.args.first
        return i if dest.is_a?(Metasm::X86_64::Reg) && names.include?(dest.to_s) && writes_dest?(ins)
      end
      nil
    end

    def writes_dest?(ins)
      !%w[cmp test push].include?(ins.opname.to_s)
    end

    def immediate?(instrs, idx, depth)
      ins = instrs[idx]
      src = ins.args[1]
      return true if ins.opname.to_s == "xor" && src.is_a?(Metasm::X86_64::Reg) && src.to_s == ins.args.first.to_s
      return true if %w[mov].include?(ins.opname.to_s) && src.is_a?(Metasm::Expression)
      return false unless depth.positive? && %w[mov].include?(ins.opname.to_s) && src.is_a?(Metasm::X86_64::Reg)

      prev = last_def(instrs, idx, family_of(src.to_s))
      !prev.nil? && immediate?(instrs, prev, depth - 1)
    end

    def literal?(instrs, idx, depth)
      ins = instrs[idx]
      src = ins.args[1]
      op = ins.opname.to_s
      return true if op == "mov" && src.is_a?(Metasm::Expression)
      return true if op == "lea" && src.is_a?(Metasm::X86_64::ModRM) && src.to_s.include?("rip")
      return false unless depth.positive? && op == "mov" && src.is_a?(Metasm::X86_64::Reg)

      prev = last_def(instrs, idx, family_of(src.to_s))
      !prev.nil? && literal?(instrs, prev, depth - 1)
    end

    def family_of(reg)
      GP_FAMILIES.find { |f| f.include?(reg) } || ARG_REGS.find { |f| f.include?(reg) } || [reg]
    end
  end
end
