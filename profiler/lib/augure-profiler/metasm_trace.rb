# frozen_string_literal: true

require "metasm"

module AugureProfiler
  # The dynamic layer, metasm-first. metasm 1.0.6 ships a ptrace Linux
  # debugger (Metasm::LinDebugger over Metasm::PTrace) with a high-level
  # API - breakpoints (bpx), hardware watchpoints (hwbp :w), register and
  # memory access, /proc maps (mappings) and a fork block for stdin/stdout
  # redirection. It decodes the same ELF the static layer reads, so a
  # runtime address maps back to the static disassembly with no second
  # model. We use it instead of shelling out to gdb; the older gdb-batch
  # path in DynamicTrace stays as the fallback when the debugger is not
  # usable (non-Linux, no PTRACE, a restricted sandbox).
  #
  # API actually used (verified against metasm-1.0.6):
  #   LinDebugger.new(path) { fork-child block }  create + trace a target
  #   #bpx(addr, oneshot) { }                     software breakpoint
  #   #hwbp(addr, :w, len, oneshot) { }           write watchpoint
  #   #continue_wait / #pc / #sp / #memory[a,n]   step/inspect
  #   #mappings -> [start, len, perms, path]      the runtime map
  #
  # Every answer here is an OBSERVATION: the profiler turns it into a
  # fact with :observed provenance, never a static inference.
  module MetasmTrace
    module_function

    # The debugger is usable on this host for this binary.
    def available?(binary = nil)
      return false unless RUBY_PLATFORM.include?("linux")
      return false unless defined?(Metasm::LinDebugger)

      true
    rescue
      false
    end

    # 1. The write-site proof. Break the vulnerable function the static
    # read named, watch the 8 bytes living at $rsp on entry (the saved
    # return slot), feed the crashing input, continue: the stop whose new
    # value carries the input's bytes IS the instruction that wrote over
    # the return address. The firing pc is attributed to its runtime
    # module by range. Returns nil when no overflow reached the slot or
    # the debugger is unusable.
    #
    # ATTRIBUTION LIMIT (D3, docs/reference.md, "write_site"). A hardware
    # write watchpoint only fires for writes the CPU performs in user
    # mode, so the pass above attributes exactly these writers:
    #   - the program's own inlined code (a loop, an inline rep movs):
    #     the pc is in the image -> "image";
    #   - a libc routine (strcpy, memcpy, ...): the pc is libc code ->
    #     "libc". The pc names the WRITER, not the program call site that
    #     invoked it (that is the return address one frame up, which this
    #     pass does not unwind);
    # and it can never see a write the KERNEL performs on the program's
    # behalf (read(), recv(), ...): no user pc exists for it, the
    # watchpoint stays silent. For that case a second, syscall-stepping
    # pass (#syscall_write_site) runs only when the first proved nothing.
    # It is best-effort and says what it proved: {via: :syscall, ...}.
    def write_site(binary, input, enter: nil)
      entry = enter || entry_point(binary)
      return nil unless entry

      proven = watch_write_site(binary, input, entry)
      proven || syscall_write_site(binary, input, entry)
    end

    def watch_write_site(binary, input, entry)
      run(binary, input) do |dbg|
        observed = nil
        head = input.to_s.b
        dbg.bpx(entry, true) do
          slot = dbg.sp
          # NOT oneshot: the slot may be written during normal teardown
          # with unrelated bytes; the fire that matters is the one whose
          # new value carries the input (the overflow), and only that one
          # ends the trace. A short input never produces it.
          dbg.hwbp(slot, :w, 8) do
            value = (safe_mem(dbg, slot, 8) || "").b
            if carries_input?(value, head)
              observed = {instruction: dbg.pc, module: module_path(dbg, dbg.pc), carries_input: true}
              throw :write_proven
            end
          end
        end
        catch(:write_proven) do
          16.times do
            break unless alive?(dbg)

            dbg.continue_wait
          end
        end
        observed
      end
    end

    # Syscalls stepped before giving up: the sink's own read is among the
    # first few after the function entry.
    SYSCALL_STOPS = 12
    # bytes of stack scanned (in words) for the wrapper's return address
    RETURN_SCAN_WORDS = 8

    # 1b. The syscall pass (best effort, D3). Step the traced process from
    # the function entry syscall by syscall (PTRACE_SYSCALL). Each
    # syscall stops twice at the same pc (entry, then exit). The write is
    # PROVEN to belong to a syscall only when the return slot is
    # unchanged at the entry stop and carries the input's bytes at the
    # exit stop of that same syscall: a user-mode write between two
    # syscalls can never satisfy both.
    #
    # The pc at the exit stop is the libc wrapper's, so the caller is
    # recovered from the stack: the first word within RETURN_SCAN_WORDS of
    # $rsp that points into the program image AND is directly preceded by
    # a call instruction (e8 rel32, ff 15 rip-relative, ff d0..d7). A
    # return address is always preceded by one; a stale pointer is not.
    # When no word validates (a wrapper that pushed a deep frame, a
    # multithreaded cancellation path) the result falls back to the
    # wrapper's own pc and module (libc) with call_site: false - the
    # writer is still proven, only the user call site is not claimed.
    # TODO(D3): unwind through wrapper frames that push (needs unwind
    # tables) so the fallback is not reached off the fast path.
    def syscall_write_site(binary, input, entry)
      head = input.to_s.b
      run(binary, input) do |dbg|
        slot = before = nil
        dbg.bpx(entry, true) do
          slot = dbg.sp
          before = (safe_mem(dbg, slot, 8) || "").b
        end
        dbg.continue_wait
        next nil unless slot && !before.empty? && alive?(dbg)

        proven = nil
        prev = nil # [pc, slot value] of the previous syscall stop
        SYSCALL_STOPS.times do
          dbg.syscall_wait
          break unless alive?(dbg)

          pc = dbg.pc
          now = (safe_mem(dbg, slot, 8) || "").b
          if prev && prev[0] == pc && prev[1] == before && now != before && carries_input?(now, head)
            proven = syscall_site(dbg, binary)
            break
          end
          prev = [pc, now]
        end
        proven
      end
    end

    def syscall_site(dbg, binary)
      site = {instruction: dbg.pc, module: module_path(dbg, dbg.pc), carries_input: true,
              via: :syscall, call_site: false}
      words = (safe_mem(dbg, dbg.sp, 8 * RETURN_SCAN_WORDS) || "").unpack("Q<*")
      words.each do |w|
        next unless image_code?(dbg, w, binary) && call_precedes?(dbg, w)

        return site.merge(instruction: w, module: module_path(dbg, w), call_site: true)
      end
      site
    rescue
      site
    end

    def image_code?(dbg, addr, binary)
      exe = File.realpath(binary)
      dbg.mappings.any? do |lo, len, perms, path|
        addr >= lo && addr < lo + len && perms.to_s.include?("x") && path && File.realpath(path) == exe
      rescue
        false
      end
    end

    # Is +ret+ a return address: the bytes before it encode a call?
    def call_precedes?(dbg, ret)
      before = safe_mem(dbg, ret - 6, 6)
      return false unless before && before.bytesize == 6

      b = before.bytes
      b[1] == 0xe8 || (b[0] == 0xff && b[1] == 0x15) || (b[4] == 0xff && (0xd0..0xd7).cover?(b[5]))
    end

    # 2. The runtime map: the regions the loader actually mapped for this
    # run, as inclusive-low/exclusive-high ranges. Break main (the decor
    # is complete by then: libc, stack and - once touched - heap are in
    # place). Returns {pie:, libc:, stack:, heap:} with nil for absent
    # regions, every value a [lo, hi] pair.
    def runtime_map(binary, input = "")
      entry = symbol_addr(binary, "main") || entry_point(binary)
      return {} unless entry

      run(binary, input) do |dbg|
        dbg.bpx(entry, true)
        dbg.continue_wait
        build_map(dbg, binary)
      end || {}
    end

    # 3a. Input-channel observation. Feed a probe, break the sink's
    # enclosing function, run to its (intact) return, and scan the
    # process stack for the longest contiguous run of the probe. That run
    # is the length the input path ACCEPTED - observed, not a static
    # frame guess. The probe must not overflow the return slot, or the
    # function never returns to the breakpoint; use a moderate length.
    # Returns the accepted length, or nil.
    def accepted_length(binary, probe, enter: nil)
      entry = enter || entry_point(binary) || symbol_addr(binary, "main")
      return nil unless entry

      run(binary, probe) do |dbg|
        landed = nil
        dbg.bpx(entry, true) do
          ret = safe_mem(dbg, dbg.sp, 8)
          target = ret&.unpack1("Q<")
          dbg.bpx(target, true) { landed = scan_run(dbg, probe) } if target
        end
        14.times do
          break if landed || !alive?(dbg)

          dbg.continue_wait
        end
        landed
      end
    end

    # 3b. Leak provenance. Run the target (benign input), capture its
    # stdout, and classify every pointer-shaped value it printed by the
    # runtime region it falls in - NOT by any symbol name. Returns a list
    # of {value:, region:} where region is :stack/:libc/:heap/:pie/
    # :unknown. The classification is an observation: the leaked bits are
    # compared to the live map.
    def leaks(binary, input = "")
      entry = symbol_addr(binary, "main") || entry_point(binary)
      return [] unless entry

      run(binary, input, capture_stdout: true) do |dbg, stdout|
        dbg.bpx(entry, true)
        dbg.continue_wait
        map = build_map(dbg, binary)
        # run to exit so every byte the program prints is in the pipe,
        # then read it (deterministic: no race with a fixed step count)
        40.times do
          break unless alive?(dbg)

          dbg.continue_wait
        end
        classify_leaks(drain(stdout), map)
      end || []
    end

    # The target's stdout for one benign run, to its exit (best-effort):
    # the raw bytes the program emitted in response to +input+. Used by
    # the minimal interactive-transition observation.
    def stdout_of(binary, input = "")
      entry = symbol_addr(binary, "main") || entry_point(binary)
      return nil unless entry

      run(binary, input, capture_stdout: true) do |dbg, stdout|
        dbg.bpx(entry, true)
        dbg.continue_wait
        20.times do
          break unless alive?(dbg)

          dbg.continue_wait
        end
        drain(stdout)
      end
    end

    # 4. Fault observation. Run the target on +input+ to its first access
    # violation and describe the fault from what the kernel and the
    # debugger saw: the faulting address and si_code (siginfo), the
    # access KIND decoded from the faulting instruction against that
    # address (never from the signal alone: x86 reports no read/write
    # bit), and the address's region against the live map. Returns
    # {si_code:, fault_addr:, access:, region:, module:} (access/region
    # nil when they cannot be established), or nil when the run does not
    # fault. The input must fit the stdin pipe buffer: the debugger
    # writes it before the target reads.
    CRASH_INPUT_MAX = 60_000

    def crash_profile(binary, input)
      return nil if input.to_s.bytesize > CRASH_INPUT_MAX

      run(binary, input) do |dbg|
        fault = nil
        32.times do
          break unless alive?(dbg)

          dbg.continue_wait
          if dbg.info.to_s.include?("access violation")
            fault = describe_fault(dbg, binary)
            break
          end
        end
        fault
      end
    end

    # --- session plumbing -------------------------------------------------

    # Create and trace the target, optionally feeding +input+ on stdin and
    # capturing its stdout, yield the debugger (and the stdout reader when
    # captured) to the block, and always tear the process down. Returns
    # the block value, or nil on any debugger failure.
    def run(binary, input = nil, capture_stdout: false)
      stdin_r, stdin_w = IO.pipe
      stdout_r, stdout_w = capture_stdout ? IO.pipe : [nil, nil]
      dbg = Metasm::LinDebugger.new(binary) do
        stdin_w.close
        $stdin.reopen(stdin_r)
        if stdout_w
          stdout_r.close
          $stdout.reopen(stdout_w)
        else
          # a non-capturing run must not leak the target's banner onto the
          # profiler's own stdout
          $stdout.reopen(File::NULL, "w")
        end
        # glibc abort messages (and the like) belong to the observation,
        # not to the profiler's own terminal
        $stderr.reopen(File::NULL, "w")
      end
      stdin_r.close
      stdout_w&.close
      stdin_w.write(input.to_s)
      stdin_w.close
      capture_stdout ? yield(dbg, stdout_r) : yield(dbg)
    rescue
      nil
    ensure
      # Tear the traced process down AND reap it. metasm's ptrace waitpid
      # is process-global: a zombie left from one session makes the next
      # session's continue_wait reap the wrong status, so a later run saw
      # a "dead" target at its first breakpoint and read empty mappings.
      # Reaping every child here keeps sequential sessions independent
      # (the spec suite creates dozens in one process).
      pid = begin
        dbg.pid
      rescue
        nil
      end
      begin
        dbg&.kill
      rescue
        nil
      end
      reap(pid)
      [stdin_r, stdin_w, stdout_r, stdout_w].each { |io|
        begin
          io&.close
        rescue
          nil
        end
      }
    end

    def reap(pid)
      return unless pid

      begin
        Process.kill("KILL", pid)
      rescue
        nil
      end
      begin
        Process.waitpid(pid) # blocking: our own zombie is collected now
      rescue
        nil
      end
      # sweep any stragglers so the next session starts clean
      loop do
        break unless begin
          Process.waitpid(-1, Process::WNOHANG)
        rescue
          nil
        end
      end
    end

    def entry_point(binary)
      static = StaticOffset.offset(binary)
      fn = static && static[:function]
      (fn && symbol_addr(binary, fn)) || symbol_addr(binary, "main")
    end

    def symbol_addr(binary, name)
      elf = Metasm::ELF.decode_file(binary)
      sym = elf.symbols.find { |s| s.name == name && s.value.to_i > 0 }
      sym&.value&.to_i
    rescue
      nil
    end

    # --- fault decoding ---------------------------------------------------

    SEGV_MAPERR = 1 # si_code: the address is not mapped at all
    PAGE = 4096

    # Memory-destination mnemonics (the operand at index 0 is WRITTEN)
    # and memory-source ones (index 0 is only read). Anything outside
    # both lists is left undecided: an unknown access kind is nil, and
    # the triage records nothing for it.
    WRITE_DEST = /\A(v?mov\w*|add|sub|and|or|xor|adc|sbb|inc|dec|neg|not|sh[lr]|sa[lr]|ro[lr]|xchg|xadd|cmpxchg\w*|set\w+|pop|stos\w*)\z/
    READ_DEST = /\A(cmp|test|bt|push|jmp|call|v?u?comis\w+|v?ptest|prefetch\w*|mul|imul|div|idiv)\z/

    def describe_fault(dbg, binary)
      dbg.ptrace.pid = dbg.tid
      si = dbg.ptrace.getsiginfo
      addr = si.si_addr.to_i
      pc = dbg.pc
      {
        si_code: si.si_code.to_i,
        fault_addr: addr,
        access: access_kind(dbg, pc, addr),
        region: fault_region(build_map(dbg, binary), addr),
        module: module_path(dbg, pc)
      }
    rescue
      nil
    end

    # The region whose mapping ends exactly where the fault begins: the
    # fault address lies in the page just past a mapped stack or heap,
    # i.e. the access ran OFF the end of that region (a pointer the
    # attacker merely controls lands nowhere near an edge).
    def fault_region(map, addr)
      %i[heap stack].find do |region|
        lo, hi = map[region]
        lo && addr >= hi && addr < hi + PAGE
      end
    end

    # :read / :write / nil. Decodes the faulting instruction and matches
    # its memory operand (or the rdi/rsi string pointers) to the
    # faulting address.
    def access_kind(dbg, pc, fault_addr)
      di = dbg.disassembler.disassemble_instruction(pc)
      ins = di&.instruction
      return nil unless ins

      op = ins.opname.to_s
      return string_access(dbg, op, fault_addr) if ins.args.empty?

      ins.args.each_with_index do |arg, idx|
        next unless arg.respond_to?(:symbolic)

        ea = effective_address(dbg, arg.symbolic(di))
        next unless ea && fault_addr >= ea && fault_addr < ea + 64

        return :write if idx.zero? && WRITE_DEST.match?(op)
        return :read if idx.zero? && READ_DEST.match?(op)
        return :read if idx.positive? && !op.match?(/\Axchg|\Axadd/)
      end
      nil
    end

    # string ops carry no explicit operand: stos writes [rdi], lods/scas
    # read the accumulator side, movs/cmps both - the fault address says
    # which pointer was bad.
    def string_access(dbg, op, fault_addr)
      near = ->(reg) { (v = dbg.get_reg_value(reg)) && fault_addr >= v && fault_addr < v + 8 }
      case op
      when /\Astos/ then :write
      when /\A(lods|scas)/ then :read
      when /\Amovs[bwdq]?\z/, /\Acmps/
        return :write if op.start_with?("movs") && near.call(:rdi)

        (near.call(:rsi) || near.call(:rdi)) ? :read : nil
      end
    end

    def effective_address(dbg, sym)
      return nil unless sym.respond_to?(:pointer)

      dbg.resolve_expr(sym.pointer).to_i
    rescue
      nil
    end

    def alive?(dbg)
      dbg.state != :dead
    rescue
      false
    end

    def safe_mem(dbg, addr, len)
      dbg.memory[addr, len]
    rescue
      nil
    end

    # The new value written over the return slot carries the input's
    # leading bytes (the call machinery never writes the input pattern).
    def carries_input?(value, head)
      return false if value.empty? || head.empty?

      width = [value.bytesize, head.bytesize, 8].min
      value.byteslice(0, width) == head.byteslice(0, width)
    end

    def module_path(dbg, pc)
      m = dbg.mappings.find { |lo, len, _p, _path| pc >= lo && pc < lo + len }
      m && m[3]
    rescue
      nil
    end

    # /proc maps -> region ranges. The program image (the binary's own
    # file-backed mappings) is labelled :pie whether or not it is actually
    # position-independent: the region means "belongs to the program
    # image", as opposed to libc/stack/heap.
    def build_map(dbg, binary)
      exe = begin
        File.realpath(binary)
      rescue
        File.expand_path(binary)
      end
      map = {}
      dbg.mappings.each do |lo, len, _perms, path|
        hi = lo + len
        key = region_key(path.to_s, exe)
        next unless key

        if map[key]
          map[key][0] = [map[key][0], lo].min
          map[key][1] = [map[key][1], hi].max
        else
          map[key] = [lo, hi]
        end
      end
      map
    rescue
      {}
    end

    # Region label from the /proc maps path. The program image is matched
    # by EXACT path (not a basename substring: a binary named "libc_demo"
    # must not be mistaken for the C library), and libc by its real shared
    # object name, so the classification is by what the loader mapped,
    # never by a coincidence in the target's filename.
    def region_key(path, exe)
      return :stack if path == "[stack]"
      return :heap if path == "[heap]"
      return :libc if path =~ %r{/libc[-.]} || File.basename(path).start_with?("libc.so")
      return :pie if path == exe

      nil
    end

    def classify_address(map, value)
      map.each { |region, (lo, hi)| return region if lo && value >= lo && value < hi }
      :unknown
    end

    def classify_leaks(text, map)
      text.to_s.scan(/0x[0-9a-f]{4,}/i).map do |hex|
        value = hex.to_i(16)
        {value: value, region: classify_address(map, value)}
      end.uniq
    end

    # The longest contiguous run, anywhere on the stack, of bytes matching
    # the probe prefix: the bytes the input path let through.
    def scan_run(dbg, probe)
      probe = probe.to_s.b
      return 0 if probe.empty?

      sp = dbg.sp
      region = dbg.mappings.find { |lo, len, _p, path| path == "[stack]" || (sp >= lo && sp < lo + len) }
      return 0 unless region

      data = safe_mem(dbg, region[0], region[1])
      return 0 unless data

      head = probe.byteslice(0, [8, probe.bytesize].min)
      best = 0
      from = 0
      while (idx = data.index(head, from))
        run = 0
        run += 1 while idx + run < data.bytesize && data.getbyte(idx + run) == probe.getbyte(run % probe.bytesize)
        best = run if run > best
        from = idx + 1
      end
      best
    rescue
      0
    end

    def drain(io)
      return "" unless io

      buf = +""
      loop do
        chunk = io.read_nonblock(4096)
        buf << chunk
      rescue
        break
      end
      buf
    end
  end
end
