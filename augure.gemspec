# frozen_string_literal: true

require_relative "lib/augure/version"

Gem::Specification.new do |spec|
  spec.name = "augure"
  spec.version = Augure::VERSION
  spec.authors = ["Gregory Epp"]
  spec.email = ["log0u7@users.noreply.github.com"]
  spec.license = "MIT"

  spec.summary = "Auditable exploitation decision layer: propose, verify, explain."
  spec.description = "Augure encodes exploitation technique selection as Datalog rules " \
                     "verified by arithmetic and SMT checks, ranked by Beta-bandit priors " \
                     "and planned by MCTS. Every decision is reproducible and explainable. " \
                     "Augure decides. It never executes."
  spec.homepage = "https://github.com/log0u7/augure"
  spec.required_ruby_version = ">= 3.4"

  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"] = "#{spec.homepage}/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  # Runtime payload only: the library, the shipped technique packs, the two
  # example fact files, the user docs and the executables. Specs, tools/,
  # bin/ (dev scripts), the Gemfile and the art prompts stay in the repo.
  spec.files = Dir.chdir(__dir__) do
    Dir.glob("lib/**/*.{rb,json}") +
      Dir.glob("packs/*.yml") +
      Dir.glob("examples/**/*.{facts,md,json,rb}") +
      Dir.glob("docs/**/*.md").grep_v(%r{\Adocs/art/}) +
      %w[LICENSE README.md CHANGELOG.md SECURITY.md exe/augure exe/augure-benchmark]
  end
  spec.bindir = "exe"
  spec.executables = %w[augure augure-benchmark]
  spec.require_paths = ["lib"]
end
