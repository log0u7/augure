# frozen_string_literal: true

# Validation-only helper (loaded with --require, never from .rspec): skip
# the two profiler examples that build a -static binary. Their libc symbol
# table is enormous and each takes >18 minutes, timing out CI; the main
# branch excludes them the same way. Every other example still runs.
RSpec.configure do |config|
  config.define_derived_metadata do |meta|
    desc = meta[:description].to_s
    meta[:slow] = true if /statically linked|no GOT \(static\)/.match?(desc)
  end
  config.filter_run_excluding :slow
end
