# frozen_string_literal: true

require "open3"
require "tmpdir"
require "fileutils"

module AugureProfiler
  # V2: a SANITIZER observation backend. It turns an AddressSanitizer /
  # UBSan report into vuln(CLASS) facts tagged :sanitizer (the tool saw
  # the fault; still an observation, never a field result).
  #
  # It is additive and optional: it runs only when the caller supplies
  # the target's SOURCE (built here with -fsanitize=address,undefined) or
  # a pre-built -fsanitize binary. With neither, or without a C compiler,
  # it records NOTHING - it never fabricates. Source that does not
  # compile raises BuildError (fail loudly).
  #
  # Report -> class, strictly from what the report states:
  #   heap-buffer-overflow  WRITE -> heap_overflow + oob_write
  #                         READ  -> oob_read
  #   stack-/global-buffer-overflow WRITE -> oob_write, READ -> oob_read
  #                         (sof is NEVER derived here: it needs the
  #                         tracer's proven return-slot write)
  #   heap-use-after-free   -> uaf
  #   attempting double-free -> double_free
  #   UBSan signed integer overflow / shift / negation -> int_overflow
  #   a one-byte WRITE exactly 0 bytes past the object -> off_by_one
  #     (instead of heap_overflow/oob_write; ASAN stops at the FIRST bad
  #     access, so a longer byte-wise overflow reads the same - a
  #     candidate-grade label, documented in the changelog)
  # MemorySanitizer (uninit) needs clang, absent here: never claimed.
  module Sanitizer
    class BuildError < StandardError; end

    module_function

    ASAN_ENV = {"ASAN_OPTIONS" => "detect_leaks=0:abort_on_error=0:exitcode=86:color=never",
                "UBSAN_OPTIONS" => "print_stacktrace=0:color=never",
                "LC_ALL" => "C"}.freeze
    RUN_TIMEOUT = 20

    ASAN_KINDS = {
      "heap-buffer-overflow" => :heap,
      "stack-buffer-overflow" => :stack,
      "global-buffer-overflow" => :global,
      "heap-use-after-free" => :uaf,
      "attempting double-free" => :double_free
    }.freeze

    UBSAN_INT = /runtime error: (?:signed integer overflow|shift exponent|left shift of|negation of)/

    # A frame in the sanitizer runtime or libc is not the program's site.
    RUNTIME_FRAME = %r{(?:^|[/(])(?:usr/)?lib[^ ]*|libasan|libubsan|libc\.so|interceptor}

    def available?
      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? { |d| File.executable?(File.join(d, "gcc")) }
    end

    # Compile +source+ with -fsanitize=address (+undefined) and return the
    # binary path. Raises BuildError when it does not compile.
    def build(source, dir: Dir.mktmpdir("augure_san"), ubsan: true)
      bin = File.join(dir, "#{File.basename(source, ".*")}_san")
      flags = ["-fsanitize=address", ("-fsanitize=undefined" if ubsan), "-g", "-O0",
        "-fno-omit-frame-pointer"].compact
      _out, err, status = Open3.capture3("gcc", source, "-o", bin, *flags)
      raise BuildError, "sanitizer build failed: #{err}" unless status.success?

      bin
    end

    # Run +binary+ on +input+ and return its stderr (the report), or nil
    # when it timed out. The exit status is irrelevant: UBSan reports and
    # keeps running.
    def run(binary, input)
      _out, err, status = Open3.capture3(ASAN_ENV, "timeout", "-k", "1", RUN_TIMEOUT.to_s, binary,
        stdin_data: input.to_s.b, binmode: true)
      (status.exitstatus == 124) ? nil : err.to_s.force_encoding(Encoding::BINARY).scrub
    end

    # Parse a report into {tool:, kind:, access:, size:, distance:, frame:,
    # classes:} or nil when it states no class we map.
    def parse(report)
      text = report.to_s.dup.force_encoding(Encoding::UTF_8).scrub
      if (m = text.match(/ERROR: AddressSanitizer: (attempting double-free|[a-z-]+)/))
        parse_asan(text, m[1])
      elsif (m = text.match(/^(\S+?):(\d+):\d+: (#{UBSAN_INT.source})/o))
        {tool: :ubsan, kind: :int_overflow, access: nil, size: nil, distance: nil,
         frame: {function: nil, file: m[1], line: m[2].to_i}, classes: ["int_overflow"]}
      end
    end

    def parse_asan(text, kind_name)
      kind = ASAN_KINDS[kind_name] or return nil
      access = text[/^(READ|WRITE) of size/, 1]&.downcase&.to_sym
      size = text[/^(?:READ|WRITE) of size (\d+)/, 1]&.to_i
      distance = text[/is located (\d+) bytes (?:after|to the right of)/, 1]&.to_i
      classes = asan_classes(kind, access, size, distance)
      return nil if classes.empty?

      {tool: :asan, kind: kind, access: access, size: size, distance: distance,
       frame: user_frame(text), classes: classes}
    end

    def asan_classes(kind, access, size, distance)
      case kind
      when :uaf then ["uaf"]
      when :double_free then ["double_free"]
      when :heap, :stack, :global
        return [] unless access # a report with no READ/WRITE line: do not guess

        if access == :read
          ["oob_read"]
        elsif size == 1 && distance&.zero?
          ["off_by_one"]
        else
          (kind == :heap) ? %w[heap_overflow oob_write] : ["oob_write"]
        end
      else []
      end
    end

    # The first stack frame that is the program's own code.
    def user_frame(text)
      text.scan(/^\s*#\d+ 0x\h+ in (\S+) (\S+?):(\d+)(?::\d+)?\s*$/).each do |fn, file, line|
        next if RUNTIME_FRAME.match?(file) || fn.start_with?("__interceptor_", "__asan_", "__ubsan_")

        return {function: fn, file: file, line: line.to_i}
      end
      nil
    end

    # Observe a crashing +input+ on a sanitizer build (+source+ or a
    # pre-built +binary+) and record :sanitizer facts on +trail+. Returns
    # the parsed finding, or nil when there is nothing to build, no
    # compiler, or the report states no class.
    def observe(trail, input:, source: nil, binary: nil)
      if binary
        record(trail, parse(run(binary, input)))
      elsif source && available?
        dir = Dir.mktmpdir("augure_san")
        begin
          record(trail, parse(run(build(source, dir: dir), input)))
        ensure
          FileUtils.rm_rf(dir)
        end
      end
    end

    def record(trail, finding)
      return nil unless finding

      finding[:classes].each { |klass| trail.sanitizer("vuln", klass) }
      if finding[:frame]
        trail.sanitizer("crash_site", "image")
        trail.sanitizer("write_site", "image") if finding[:access] == :write
      end
      finding
    end
  end
end
