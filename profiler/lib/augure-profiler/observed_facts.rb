# frozen_string_literal: true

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

    # Run the fuzzer to discover a crashing input, then qualify the first
    # crash. Returns {input:, site:} or nil when nothing crashed/qualified.
    def discover_and_qualify(trail, binary, inputs: 60, max_len: 256, rng: Random.new)
      crashes = Fuzzer.run(binary, inputs: inputs, max_len: max_len, rng: rng)
      crashes.each do |crash|
        site = qualify_crash(trail, binary, crash[:input])
        return {input: crash[:input], site: site} if site
      end
      nil
    end

    # Goal 3a: input-channel constraints. The accepted length observed by
    # running the sink and measuring what landed, and the bytes that
    # truncate the input path (a candidate byte that shortens the
    # accepted run is a transforming/rejecting byte - gets stops at a
    # newline, scanf("%s") at whitespace, strcpy at a NUL).
    def observe_channel(trail, binary, probe: ("A" * 32).b,
      bad_candidates: [0x00, 0x0a, 0x20, 0xff])
      return unless backend(binary) == :metasm

      accepted = MetasmTrace.accepted_length(binary, probe)
      trail.observed("input_max_len", accepted) if accepted&.positive?

      bad_candidates.each do |byte|
        marker = ("A" * 8).b
        candidate = marker + byte.chr.b + marker
        run = MetasmTrace.accepted_length(binary, candidate)
        # the candidate truncated the run before its own position
        trail.observed("input_badchar", byte) if run && run < candidate.bytesize && run <= marker.bytesize
      end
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
