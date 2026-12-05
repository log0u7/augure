# frozen_string_literal: true

# Augure's correct-decision rate on the external documented corpus: the
# measured, re-runnable accuracy number (see docs/decision-rate.md for what
# it does and does not mean).
#
#   bundle exec ruby tools/decision_rate.rb             report to stdout (markdown)
#   bundle exec ruby tools/decision_rate.rb --json      the numbers as JSON
#   bundle exec ruby tools/decision_rate.rb --write     regenerate docs/decision-rate.md
#   bundle exec ruby tools/decision_rate.rb --check     exit 1 if the committed report is stale
#   --seeds N                                           draws per entry (default 20)
#
# Reads the corpus, never writes it.

require "json"
require "optparse"
require_relative "../lib/augure"

ROOT = File.expand_path("..", __dir__)
CORPUS = File.join(ROOT, "lib", "augure", "ctf_corpus.json")
REPORT = File.join(ROOT, "docs", "decision-rate.md")

mode = :print
seeds = Augure::DecisionRate::DEFAULT_SEEDS.size
OptionParser.new do |opts|
  opts.banner = "Usage: ruby tools/decision_rate.rb [--json | --write | --check] [--seeds N]"
  opts.on("--json", "Emit the metrics as JSON") { mode = :json }
  opts.on("--write", "Regenerate docs/decision-rate.md") { mode = :write }
  opts.on("--check", "Fail when docs/decision-rate.md is not what the code produces") { mode = :check }
  opts.on("--seeds N", Integer, "Seeds for the sampled selection (default #{seeds})") { |n| seeds = n }
end.parse!(ARGV)

corpus = JSON.parse(File.read(CORPUS))
packs = Augure::PackLoader.load_dir(File.join(ROOT, "packs"))
result = Augure::DecisionRate.measure(corpus, packs: packs, seeds: 1..seeds)
markdown = Augure::DecisionRate.render_markdown(result, corpus_sha256: Augure::DecisionRate.corpus_digest(CORPUS))

case mode
when :json
  puts JSON.pretty_generate(result.merge(corpus_sha256: Augure::DecisionRate.corpus_digest(CORPUS)))
when :write
  File.write(REPORT, markdown)
  warn "wrote #{REPORT}"
when :check
  if File.exist?(REPORT) && File.read(REPORT) == markdown
    puts "ok    docs/decision-rate.md is current"
  else
    warn "STALE docs/decision-rate.md: run `bundle exec ruby tools/decision_rate.rb --write`"
    exit 1
  end
else
  puts markdown
end
