# frozen_string_literal: true

require_relative "../lib/augure/version"

Gem::Specification.new do |spec|
  spec.name = "augure-mcp"
  spec.version = Augure::VERSION
  spec.authors = ["Gregory Epp"]
  spec.email = ["log0u7@users.noreply.github.com"]
  spec.license = "MIT"

  spec.summary = "Read-only MCP server exposing the augure decision layer to LLM agents."
  spec.description = "Three read-only tools: analyze_target (facts in, decision + " \
                     "provenance out), list_rules, explain_technique. The LLM proposes, " \
                     "augure disposes - the decision layer every security agent can call."
  spec.homepage = "https://github.com/log0u7/augure"
  spec.required_ruby_version = ">= 3.4"

  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"] = "#{spec.homepage}/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir.chdir(__dir__) do
    Dir.glob("lib/**/*.rb") + %w[LICENSE README.md exe/augure-mcp]
  end
  spec.bindir = "exe"
  spec.executables = ["augure-mcp"]
  spec.require_paths = ["lib"]

  # Released in lockstep with the core: same version, patch-level compatible.
  spec.add_dependency "augure", "~> #{Augure::VERSION}"
  spec.add_dependency "mcp", "~> 1.6"
end
