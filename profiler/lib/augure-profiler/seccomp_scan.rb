# frozen_string_literal: true

require "metasm"

module AugureProfiler
  # C4: a STATIC read of the seccomp control call, by what the call site
  # shows - never by the mere presence of an import. A binary that imports
  # prctl for PR_SET_NAME or PR_SET_DUMPABLE installs no filter; claiming
  # seccomp("true") from the import was an over-approximation that routed
  # the orw pack and stood the execve techniques down.
  #
  # What is read (x86-64 only; other architectures return no call):
  #   - a PLT call to prctl: the first argument (rdi) is traced back to an
  #     immediate. 22 (PR_SET_SECCOMP) -> "prctl_set_seccomp"; any other
  #     immediate -> "prctl_other"; not traceable (a runtime value, an
  #     undecodable setup) -> "prctl_unresolved".
  #   - a PLT call to libc's syscall(): number 317 (seccomp(2)) ->
  #     "seccomp_syscall"; number 157 (prctl) is read like a prctl call
  #     through its second argument.
  #   - an inline `syscall` instruction: rax immediate 317 ->
  #     "seccomp_syscall"; rax 157 with rdi 22 -> "prctl_set_seccomp".
  #     An inline syscall whose number is not an immediate claims nothing
  #     (it is not even reported: absent evidence, not a "maybe").
  #
  # Only prctl_set_seccomp and seccomp_syscall derive seccomp("true") (the
  # rule is data, rules.rb). prctl_other / prctl_unresolved are recorded
  # as facts for audit but claim nothing: an undeterminable subcommand is
  # reported honestly as unresolved, not rounded up to a filter.
  module SeccompScan
    PR_SET_SECCOMP = 22
    SYS_SECCOMP = 317
    SYS_PRCTL = 157

    module_function

    # The distinct classifications, in a stable order.
    ORDER = %w[prctl_set_seccomp seccomp_syscall prctl_other prctl_unresolved].freeze

    def calls(path)
      found = scan(path)
      ORDER.select { |c| found.include?(c) }
    end

    def scan(path)
      stubs = StaticOffset.import_stubs(path)
      watched = stubs.slice("prctl", "syscall").invert
      elf = Metasm::ELF.decode_file(path)
      text = elf.sections.find { |s| s.name == ".text" }
      return [] unless text

      data = StaticOffset.section_data(path, text)
      bytes = data.bytes
      found = []
      bytes.each_index do |i|
        if bytes[i] == 0xe8 && i + 5 <= bytes.size
          target = text.addr + i + 5 + bytes[(i + 1)..(i + 4)].pack("C*").unpack1("l<")
          fn = watched[target]
          next unless fn

          instrs = SinkScan.instructions_before(elf, data, text, text.addr + i)
          found << classify_plt(fn, instrs)
        elsif bytes[i] == 0x0f && bytes[i + 1] == 0x05
          instrs = SinkScan.instructions_before(elf, data, text, text.addr + i)
          found << classify_inline(instrs)
        end
      end
      found.compact
    rescue Metasm::ParseError, Metasm::InvalidExeFormat
      []
    end

    def classify_plt(function, instrs)
      if function == "prctl"
        classify_prctl(immediate_arg(instrs, 0))
      else
        number = immediate_arg(instrs, 0)
        return "seccomp_syscall" if number == SYS_SECCOMP
        return classify_prctl(immediate_arg(instrs, 1)) if number == SYS_PRCTL

        nil
      end
    end

    def classify_inline(instrs)
      number = immediate_reg(instrs, %w[rax eax ax al])
      return "seccomp_syscall" if number == SYS_SECCOMP
      return nil unless number == SYS_PRCTL

      classify_prctl(immediate_arg(instrs, 0))
    end

    def classify_prctl(command)
      return "prctl_unresolved" if command.nil?

      (command == PR_SET_SECCOMP) ? "prctl_set_seccomp" : "prctl_other"
    end

    def immediate_arg(instrs, index)
      immediate_reg(instrs, SinkScan::ARG_REGS.fetch(index))
    end

    # The integer a register holds at the end of +instrs+ when its last
    # definition is an immediate (directly, through xor-zeroing, or one
    # mov-from-register hop at a time); nil otherwise.
    def immediate_reg(instrs, names, depth = SinkScan::TRACE_DEPTH, before = nil)
      return nil unless instrs

      before ||= instrs.size
      idx = SinkScan.last_def(instrs, before, names)
      return nil unless idx

      ins = instrs[idx]
      op = ins.opname.to_s
      src = ins.args[1]
      return 0 if op == "xor" && src.is_a?(Metasm::X86_64::Reg) && src.to_s == ins.args.first.to_s
      return nil unless op == "mov"
      return const_value(src) if src.is_a?(Metasm::Expression)
      return nil unless depth.positive? && src.is_a?(Metasm::X86_64::Reg)

      immediate_reg(instrs, SinkScan.family_of(src.to_s), depth - 1, idx)
    end

    def const_value(expr)
      value = expr.reduce
      value.is_a?(Integer) ? value : nil
    rescue
      nil
    end
  end
end
