# frozen_string_literal: true

require "open3"
require "json"
require "rubygems"

RSpec.describe "packaging" do
  root = File.expand_path("..", __dir__)
  gemspecs = {
    "augure" => File.join(root, "augure.gemspec"),
    "augure-profiler" => File.join(root, "profiler", "augure-profiler.gemspec"),
    "augure-mcp" => File.join(root, "mcp_server", "augure-mcp.gemspec")
  }

  def load_spec(path)
    Dir.chdir(File.dirname(path)) { Gem::Specification.load(File.basename(path)) }
  end

  gemspecs.each do |name, path|
    describe name do
      let(:spec) { load_spec(path) }

      it "loads, is named correctly and carries a single-source version" do
        expect(spec).not_to be_nil
        expect(spec.name).to eq(name)
        expect(spec.version.to_s).to eq(Augure::VERSION)
      end

      it "has complete metadata and a ruby floor" do
        expect(spec.summary).not_to be_empty
        expect(spec.description).not_to be_empty
        expect(spec.homepage).to start_with("https://")
        expect(spec.license).to eq("MIT")
        expect(spec.required_ruby_version.to_s).to eq(">= 3.4")
        expect(spec.metadata.keys).to include("source_code_uri", "changelog_uri")
      end

      it "ships only files that exist, and no test or dev cruft" do
        dir = File.dirname(path)
        spec.files.each { |f| expect(File).to exist(File.join(dir, f)), "missing #{f}" }
        expect(spec.files.grep(%r{\A(spec|tools|bin)/|Gemfile|\.lock\z|\Adocs/art/})).to be_empty
        expect(spec.files).to include("LICENSE")
        spec.executables.each { |e| expect(spec.files).to include("exe/#{e}") }
      end
    end
  end

  it "keeps the core free of runtime dependencies" do
    expect(load_spec(gemspecs["augure"]).runtime_dependencies).to be_empty
  end

  it "pins the sub-gems to the core release they were built with" do
    %w[augure-profiler augure-mcp].each do |name|
      dep = load_spec(gemspecs[name]).runtime_dependencies.find { |d| d.name == "augure" }
      expect(dep).not_to be_nil
      expect(dep.requirement).to be_satisfied_by(Gem::Version.new(Augure::VERSION))
    end
  end

  it "reports one version through every gem's VERSION constant" do
    require "augure-profiler/version"
    require "augure-mcp/version"
    expect([AugureProfiler::VERSION, AugureMcp::VERSION]).to all(eq(Augure::VERSION))
  end

  it "keeps Gemfile.lock coherent with the gemspec versions and dependencies" do
    lock = File.read(File.join(root, "Gemfile.lock"))
    %w[augure augure-profiler augure-mcp].each do |name|
      expect(lock).to include("    #{name} (#{Augure::VERSION})")
    end
    expect(lock).to include("augure (~> #{Augure::VERSION})")
  end
end

RSpec.describe "exe/ entrypoints smoke" do
  root = File.expand_path("..", __dir__)
  {
    "exe/augure" => /Usage:/,
    "exe/augure-benchmark" => /Usage: augure-benchmark/,
    "profiler/exe/augure-profile" => /Usage: augure-profile/
  }.each do |rel, banner|
    describe rel do
      let(:exe) { File.join(root, rel) }

      it "loads and prints usage on --help (exit 0)" do
        out, err, status = Open3.capture3(exe, "--help")
        expect(status.exitstatus).to eq(0), err
        expect(out).to match(banner)
      end

      it "does not crash with no arguments (usage, non-zero exit, no backtrace)" do
        out, err, status = Open3.capture3(exe)
        expect(status.exitstatus).to eq(1)
        expect(out + err).to match(banner)
        expect(err).not_to match(/\(\w*Error\)|\.rb:\d+:in /)
      end
    end
  end

  describe "mcp_server/exe/augure-mcp" do
    let(:exe) { File.join(root, "mcp_server", "exe", "augure-mcp") }

    it "starts and exits cleanly when stdin closes" do
      _out, err, status = Open3.capture3(exe, stdin_data: "")
      expect(status.exitstatus).to eq(0), err
    end

    it "answers an initialize request on stdio" do
      request = JSON.generate({jsonrpc: "2.0", id: 1, method: "initialize", params: {protocolVersion: "2025-03-26", capabilities: {}, clientInfo: {name: "smoke", version: "0"}}})
      out, err, status = Open3.capture3(exe, stdin_data: request + "\n")
      expect(status.exitstatus).to eq(0), err
      expect(JSON.parse(out.lines.first).dig("result", "serverInfo")).not_to be_nil
    end
  end
end
