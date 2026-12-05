# augure-mcp

Read-only [MCP](https://modelcontextprotocol.io) server exposing the
[augure](https://github.com/log0u7/augure) decision layer to LLM agents over
stdio. Three tools: `analyze_target` (facts in, decision and provenance out),
`list_rules` and `explain_technique`. The LLM proposes, augure disposes.

```sh
augure-mcp   # speaks JSON-RPC on stdin/stdout
```

Released in lockstep with the `augure` gem (same version). See the
[main repository](https://github.com/log0u7/augure) for the documentation.

License: MIT.
