# frozen_string_literal: true

require "open3"

module AugureProfiler
  # Turns runtime OBSERVATIONS into facts with :observed provenance, on a
  # Provenance::Trail. The division of labour of the whole dynamic layer:
  #
  #   the fuzzer PROPOSES a candidate (a crash by signal: "something is
  #   wrong here") and the tracer PROVES it (a watchpoint that fires on
  #   the return slot while carrying the input's bytes: "the overflow
  #   writes the saved return address"). A candidate is never a fact; an
  #   observation is. This keeps the fact base honest - the exact rule
  #   the November contamination broke by writing down answers it had not
  #   observed.
  #
  # Every derivation here reads the binary's live behaviour, never a
  # symbol name: the write-site is attributed by runtime module range,
  # the leak region by comparing the leaked bits to the live map, the
  # input length by scanning what the sink actually accepted.
  module ObservedFacts
    module_function

    # Prefer the metasm debugger; fall back to the gdb-batch tracer only
    # for the write-site when metasm is not usable on this host.
    def backend(binary)
      MetasmTrace.available?(binary) ? :metasm : :gdb
    end

    # Goal 4: a fuzzer-found crash, QUALIFIED by the tracer into a fact.
    # The crash is the candidate; the watchpoint proof is what records
    # vuln("sof") with :observed provenance (verifying the static read
    # when the profiler already derived it) plus the observed write site.
    # Returns the write-site observation, or nil when the crash could not
    # be qualified (no proven write over the return slot).
    def qualify_crash(trail, binary, crash_input)
      site = write_site(binary, crash_input)
      return nil unless site && site[:carries_input]

      label = region_label(site[:module], binary)
      trail.observed("vuln", "sof")
      trail.observed("crash_site", label)
      trail.observed("write_site", label)
      site.merge(region: label)
    end

    # glibc's own abort messages, mapped to a vuln class ONLY when the
    # message is unambiguous. "double free or corruption (out)" and
    # "(!prev)" are printed for header corruption AND double frees alike,
    # "free(): invalid pointer" for any bad pointer: those are left
    # unclassified (nil), never guessed. First match wins.
    GLIBC_ABORTS = [
      [/double free detected in tcache/, "double_free"],
      [/double free or corruption \(fasttop\)/, "double_free"],
      [/malloc\(\): corrupted top size/, "heap_overflow"],
      [/free\(\): invalid next size/, "heap_overflow"],
      [/corrupted size vs\. prev_size/, "heap_overflow"],
      [/malloc\(\): (?:invalid size|mismatching next->prev_size|corrupted unsorted chunks)/, "heap_overflow"]
    ].freeze

    SIGABRT = 6

    def glibc_abort_class(message)
      GLIBC_ABORTS.each { |re, klass| return klass if re.match?(message.to_s) }
      nil
    end

    # Run the binary on +input+ and return {message:, vuln:} when the C
    # runtime itself aborted it (killed by SIGABRT, message on stderr).
    # The abort signal is required so a program merely PRINTING such a
    # sentence is not taken for a glibc observation.
    def glibc_abort(binary, input)
      _out, err, status = Open3.capture3({"LC_ALL" => "C"}, binary,
        stdin_data: input.to_s.b, binmode: true, rlimit_core: 1)
      return nil unless status.signaled? && status.termsig == SIGABRT

      {message: err.to_s.lines.first.to_s.strip, vuln: glibc_abort_class(err)}
    rescue
      nil
    end

    # The fault classes: a MAPERR fault just past the end of the heap or
    # stack mapping, by access kind. The heap write is the heap
    # overflow; a stack write that was NOT proven to carry the input over
    # the return slot is only oob_write (sof needs that proof).
    FAULT_CLASSES = {
      [:heap, :write] => "heap_overflow",
      [:heap, :read] => "oob_read",
      [:stack, :write] => "oob_write",
      [:stack, :read] => "oob_read"
    }.freeze

    def fault_class(fault)
      return nil unless fault && fault[:si_code] == MetasmTrace::SEGV_MAPERR

      FAULT_CLASSES[[fault[:region], fault[:access]]]
    end

    # V4: classify a crashing input into a vuln CLASS, strictly from
    # observation, strongest evidence first:
    #   1. a proven input-carrying write over the return slot -> sof;
    #   2. an unambiguous glibc abort message -> double_free /
    #      heap_overflow;
    #   3. a traced fault whose access kind and region the debugger
    #      established -> heap_overflow / oob_read / oob_write.
    # Anything ambiguous records NOTHING and returns nil: the signal
    # alone never names a class. Returns {vuln:, evidence:, ...} or nil.
    #
    # +source+ (optional) adds the sanitizer backend: the target's source
    # is rebuilt with -fsanitize and the report parsed into :sanitizer
    # facts. It enriches a classified crash and classifies one the
    # runtime layers could not (evidence: :sanitizer); no source, no
    # sanitizer fact.
    def triage_crash(trail, binary, crash_input, source: nil)
      result = triage_runtime(trail, binary, crash_input)
      return result unless source

      finding = Sanitizer.observe(trail, source: source, input: crash_input)
      return result unless finding

      result || {vuln: finding[:classes].first, evidence: :sanitizer, sanitizer: finding}
    end

    def triage_runtime(trail, binary, crash_input)
      if (site = qualify_crash(trail, binary, crash_input))
        return {vuln: "sof", evidence: :return_slot_write, site: site}
      end

      abort = glibc_abort(binary, crash_input)
      if abort&.dig(:vuln)
        trail.observed("vuln", abort[:vuln])
        trail.observed("crash_site", "libc")
        return {vuln: abort[:vuln], evidence: :glibc_message, message: abort[:message]}
      end
      return nil if abort # an abort we cannot attribute: no fault to read

      fault = MetasmTrace.crash_profile(binary, crash_input)
      klass = fault_class(fault)
      return nil unless klass

      label = region_label(fault[:module], binary)
      trail.observed("vuln", klass)
      trail.observed("crash_site", label)
      trail.observed("write_site", label) if fault[:access] == :write
      {vuln: klass, evidence: :fault, access: fault[:access], region: fault[:region]}
    end

    # Run the fuzzer to discover a crashing input, then triage the first
    # crash that classifies. Returns {input:, site:, triage:} (site is the
    # write-site for a proven sof, else nil) or nil when nothing
    # crashed/classified.
    def discover_and_qualify(trail, binary, inputs: 60, max_len: 256, rng: Random.new)
      crashes = Fuzzer.run(binary, inputs: inputs, max_len: max_len, rng: rng)
      crashes.each do |crash|
        triage = triage_crash(trail, binary, crash[:input])
        return {input: crash[:input], site: triage[:site], triage: triage} if triage
      end
      nil
    end

    # Goal 3a: input-channel constraints. The accepted length observed by
    # running the sink and measuring what landed, and EVERY byte value
    # that truncates or transforms the input path (gets stops at a
    # newline, scanf("%s") at whitespace, strcpy at a NUL, a custom
    # filter at whatever it rejects).
    #
    # Probe strategy (D2). Each probe run costs one debugger session
    # (0.05-0.5s), so 256 solo runs would be slow. Instead the sweep is
    # observation-driven and batched:
    #   1. the candidates go into chunks of +chunk+ bytes (default 24, so
    #      the probe stays the base probe's size: a small buffer is not
    #      overflowed), each chunk behind an 8-byte marker;
    #   2. one run per chunk: the accepted run is the matching prefix of
    #      the probe, so a run that stops short names the FIRST byte that
    #      did not land (position = run - marker). A run that covers the
    #      whole probe clears the entire chunk in one shot;
    #   3. a named byte is CONFIRMED in isolation (marker + byte + marker,
    #      the original criterion) before it is recorded: a LENGTH cap
    #      (fgets(buf, 16)) also stops a run, and must not be pinned on an
    #      innocent byte. An unconfirmed stop falls back to testing the
    #      rest of the chunk byte by byte;
    #   4. a confirmed byte is recorded and the chunk resumes AFTER it, so
    #      every later bad byte is still found.
    # Cost: ceil(255/24) = 11 runs for a clean channel, +2 per bad byte
    # (the re-probe of the chunk's tail and the confirmation). 0x41 (the
    # marker byte) is tested alone behind a different marker. An
    # input cap measured by the base probe shrinks the chunk to fit under
    # it. An unmeasurable run (nil: the sink never returned to the breakpoint, or
    # the marker itself did not land) records NOTHING for that chunk.
    BADCHAR_MARKER = ("A" * 8).b
    BADCHAR_ALT_MARKER = ("B" * 8).b
    BADCHAR_CHUNK = 24

    def observe_channel(trail, binary, probe: ("A" * 32).b,
      bad_candidates: (0..255).to_a, chunk: BADCHAR_CHUNK)
      return unless backend(binary) == :metasm

      entry = MetasmTrace.entry_point(binary) # once: it re-reads the binary
      accepted = MetasmTrace.accepted_length(binary, probe, enter: entry)
      trail.observed("input_max_len", accepted) if accepted&.positive?

      # a measured cap (fewer bytes accepted than the probe offered) bounds
      # the chunk: bytes past it could never land and would be blamed on
      # the chunk's first byte. A cap inside the marker is unmeasurable.
      if accepted && accepted < probe.bytesize
        return if accepted <= BADCHAR_MARKER.bytesize

        chunk = [chunk, accepted - BADCHAR_MARKER.bytesize].min
      end

      sweep_badchars(binary, bad_candidates, entry, chunk).each do |byte|
        trail.observed("input_badchar", byte)
      end
    end

    # The sorted byte values of +candidates+ that truncate/transform the
    # input path (see the strategy above).
    def sweep_badchars(binary, candidates, entry, chunk)
      marker_byte = BADCHAR_MARKER.getbyte(0)
      pool = candidates.uniq
      found = []
      pool.reject { |b| b == marker_byte }.each_slice(chunk) do |slice|
        found.concat(bad_in_chunk(binary, slice, entry, BADCHAR_MARKER))
      end
      found << marker_byte if pool.include?(marker_byte) && truncates?(binary, marker_byte, entry, BADCHAR_ALT_MARKER)
      found.sort
    end

    def bad_in_chunk(binary, bytes, entry, marker)
      found = []
      remaining = bytes.dup
      until remaining.empty?
        probe = marker + remaining.pack("C*")
        run = MetasmTrace.accepted_length(binary, probe, enter: entry)
        return found if run.nil? || run < marker.bytesize # unmeasurable: claim nothing
        return found if run >= probe.bytesize             # the whole tail landed

        at = run - marker.bytesize
        unless truncates?(binary, remaining[at], entry, marker)
          # the stop is not this byte's doing (a length cap, context):
          # test the tail one byte at a time instead of guessing
          return found + remaining[at..].select { |b| truncates?(binary, b, entry, marker) }
        end

        found << remaining[at]
        remaining = remaining[(at + 1)..]
      end
      found
    end

    # The original single-byte criterion: the byte, between two markers,
    # shortened the accepted run to at or before its own position.
    def truncates?(binary, byte, entry, marker)
      candidate = marker + byte.chr.b + marker
      run = MetasmTrace.accepted_length(binary, candidate, enter: entry)
      !run.nil? && run < candidate.bytesize && run <= marker.bytesize
    end

    # Goal 3b: leak provenance. Each pointer the program printed, tagged
    # with the runtime region it belongs to (by range, not by symbol).
    def observe_leaks(trail, binary, input = "")
      return unless backend(binary) == :metasm

      MetasmTrace.leaks(binary, input).each do |leak|
        region = leak[:region].to_s
        next if region == "unknown"

        trail.observed("leak_region", region)
        trail.observed("leaked_address", region, leak[:value])
      end
    end

    # Goal 3c: interactive protocol, best-effort. Two distinct inputs; if
    # the program's output changes in response, a state transition was
    # observed. This is the MINIMAL transition fact - full menu-state
    # modelling (the heap/uaf families' alloc/free/edit protocol) is not
    # built here; see the report's open gaps.
    def observe_transition(trail, binary, probe_a: "1\n".b, probe_b: "2\n".b)
      return unless backend(binary) == :metasm

      out_a = MetasmTrace.stdout_of(binary, probe_a)
      out_b = MetasmTrace.stdout_of(binary, probe_b)
      return if out_a.nil? || out_b.nil?

      trail.observed("observed_transition", "state_changed") if out_a != out_b
    end

    # The write-site, metasm first with a gdb-batch fallback, normalised
    # to {instruction:, module:, carries_input:}.
    def write_site(binary, input)
      if backend(binary) == :metasm
        MetasmTrace.write_site(binary, input)
      else
        site = DynamicTrace.write_site(binary, input)
        site && {instruction: site[:instruction], module: site[:function], carries_input: true}
      end
    end

    # A generic region label for a firing-pc module path: never a host
    # path or a target symbol - "libc" or "image" (the program's own
    # code) or "other".
    def region_label(module_path, binary)
      p = module_path.to_s
      return "libc" if p.include?("libc")
      return "image" if !p.empty? && File.basename(p) == File.basename(binary)

      "other"
    end
  end
end
