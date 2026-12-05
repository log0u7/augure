# frozen_string_literal: true

require "augure"

# C1: a layout names a writable scratch region BY ROLE, never by a
# target address or symbol. The role set is closed.
RSpec.describe "generic writable anchor in the slot vocabulary" do
  def pack_with(layout)
    Augure::Pack.load_hash(
      "technique" => "anchor_probe", "author" => "spec", "source" => "spec",
      "rules" => [{"id" => "app_anchor_probe", "head" => %w[applicable anchor_probe],
                   "conditions" => [%w[fact vuln sof]]}],
      "kb" => [{"id" => "anchor_probe_001", "technique" => "anchor_probe", "description" => "x", "success_rate" => 0.5}],
      "mcts" => {"requires" => [], "provides" => ["shell"], "terminal" => true, "success" => 0.5},
      "priors" => [5, 5],
      "build" => {"technique" => "anchor_probe", "layout" => layout}
    )
  end

  it "exposes a closed set of anchor roles" do
    expect(Augure::Pack::ANCHOR_ROLES).to include("bss", "writable_scratch")
  end

  it "accepts an anchor slot naming a known role" do
    expect(pack_with([["padding", "measured_offset"], %w[anchor bss]]).build["layout"]).to include(%w[anchor bss])
    expect { pack_with([%w[anchor writable_scratch]]) }.not_to raise_error
  end

  it "accepts an anchor:ROLE ref inside a chain slot" do
    expect { pack_with([["chain", "anchor:bss", "const:1"]]) }.not_to raise_error
  end

  it "rejects an unknown role, a missing role and a literal address or symbol" do
    expect { pack_with([%w[anchor stack_of_target]]) }.to raise_error(Augure::PackError, /anchor.*role/)
    expect { pack_with([["anchor"]]) }.to raise_error(Augure::PackError, /anchor.*role/)
    expect { pack_with([%w[anchor 0x601000]]) }.to raise_error(Augure::PackError, /anchor.*role/)
    expect { pack_with([["chain", "anchor:0x601000"]]) }.to raise_error(Augure::PackError, /anchor.*role/)
  end

  it "never counts an anchor as an unresolved fact ref" do
    p = pack_with([["padding", "measured_offset"], %w[anchor bss], ["chain", "anchor:bss"]])
    d = Augure::Pipeline.analyze(facts: %(vuln("sof").\n), packs: [p], plan: false, buildable: [])
    expect(d[:buildability]["anchor_probe"]).to include(buildable: true, unresolved: 0)
  end
end
