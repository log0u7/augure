#!/usr/bin/env ruby
# frozen_string_literal: true

# Replays every example in examples/examples.json through the real CLI
# (exe/augure analyze), prints the facts it feeds in and the decision it
# gets out, and exits non-zero if a decision differs from the one the
# manifest records. Synthetic inputs only; nothing here touches the
# external corpus.
#
#   ruby examples/replay.rb                 replay all of them
#   ruby examples/replay.rb rop srop        replay the named families
#   ruby examples/replay.rb --quiet         one line per example
#   ruby examples/replay.rb --manifest FILE replay another manifest (facts
#                                           paths are relative to it)

require "json"
require "open3"
require "optparse"

ROOT = File.expand_path("..", __dir__)
EXE = File.join(ROOT, "exe", "augure")

# Replays one manifest entry. Returns [decision, problems].
def replay(entry, seed, dir)
  facts_path = File.join(dir, entry["facts"])
  cmd = [EXE, "analyze", facts_path, "--json", "--seed", seed.to_s]
  cmd += ["--packs", File.join(ROOT, "packs")] if entry["packs"]
  out, err, status = Open3.capture3(*cmd)
  return [nil, ["exit #{status.exitstatus}: #{err.strip}"]] unless status.success?

  decision = JSON.parse(out)
  problems = []
  problems << "selected #{decision["selected"].inspect}, expected #{entry["selected"].inspect}" if decision["selected"] != entry["selected"]
  if decision["applicable"].sort != entry["applicable"].sort
    problems << "applicable #{decision["applicable"].sort}, expected #{entry["applicable"].sort}"
  end
  [decision, problems]
end

quiet = false
manifest_path = File.join(ROOT, "examples", "examples.json")
OptionParser.new do |opts|
  opts.banner = "Usage: ruby examples/replay.rb [--quiet] [family ...]"
  opts.on("--quiet", "One line per example") { quiet = true }
  opts.on("--manifest FILE", "Replay another manifest") { |v| manifest_path = File.expand_path(v) }
end.parse!(ARGV)

manifest = JSON.parse(File.read(manifest_path))
dir = File.dirname(manifest_path)
entries = manifest["examples"]
entries = entries.select { |e| ARGV.include?(e["family"]) } unless ARGV.empty?
abort "no such example: #{ARGV.join(", ")}" if entries.empty?

failures = 0
entries.each do |entry|
  decision, problems = replay(entry, manifest["seed"], dir)
  unless quiet
    puts "== #{entry["family"]}  (#{File.basename(dir)}/#{entry["facts"]})"
    puts File.readlines(File.join(dir, entry["facts"]), chomp: true).map { |l| "   #{l}" }
  end
  arrow = quiet ? "" : "-> "
  if problems.empty?
    puts "#{arrow}ok    #{entry["family"]}: selected #{decision["selected"]}, applicable #{decision["applicable"].join(", ")}"
  else
    failures += 1
    puts "#{arrow}FAIL  #{entry["family"]}: #{problems.join("; ")}"
  end
  puts unless quiet
end

puts "#{entries.size - failures}/#{entries.size} examples reproduce their recorded decision"
exit(failures.zero? ? 0 : 1)
