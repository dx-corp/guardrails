# Cursor Hook Integration

Deixic Guardrails uses the same command runner for Cursor:

```bash
code-guardrails hook prompt
code-guardrails hook pre-tool
code-guardrails hook pre-mcp
code-guardrails hook post-tool
```

Recommended setup:

1. Run `code-guardrails-server`.
2. Run `code-guardrails-mcp-http` and register it as a Cursor MCP server.
3. Configure Cursor hooks to call the command matching the lifecycle event:
   - prompt/user-message event: `code-guardrails hook prompt`
   - before built-in edit/shell execution: `code-guardrails hook pre-tool`
   - when a trusted adapter supplies typed `room_mcp_invocation`, before MCP
     execution: `code-guardrails hook pre-mcp`
   - after edit/tool execution: `code-guardrails hook post-tool`

The hook runner accepts JSON on stdin and emits either additional context or a
blocking decision. If your Cursor version expects a different output shape, keep
the command invocation and adapt only `internal/command/cli`.

The generic Cursor hook does not infer MCP identity from a displayed tool name.
Use `pre-mcp` only behind a trusted adapter, or enforce MCP through a verified
proxy calling the typed `EvaluateMcpInvocation` endpoint.
