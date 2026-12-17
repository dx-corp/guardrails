# Deixic Guardrails

Deixic Guardrails checks changes made by coding agents against your repository policies. The CLI and
stdio MCP server default to Deixic and use your signed-in workspace.

## Hosted quick start

Install Deixic Code for sign-in. In Mono, run `make deixic-install` and add
`.local/bin` to your PATH. This installs `deixic`, the checker and the MCP server.

From the [public repository](https://github.com/dx-corp/guardrails), run
`go install ./cmd/code-guardrails ./cmd/code-guardrails-mcp` and put Go’s bin
directory on your PATH. If you do not have the Deixic CLI, use
`code-guardrails` in place of `deixic guardrails` in the commands below.
Both run the same checker.

1. Run `deixic guardrails login` if you need to sign in with a device code.
2. In [Code Security](https://app.deixic.com/code-security), open **Guardrails**.
   A workspace admin can open a GitHub repository by owner/name, publish a
   policy in audit, warn or block mode and grant access to a Deixic subject.
   The first publisher receives access. Restoring a version leaves grants alone.
3. In a checkout with a GitHub origin, run `deixic guardrails rules` and `deixic guardrails check`.
   To target an explicit policy, set `CODE_GUARDRAILS_REPOSITORY=owner/name`.
   Check sends the tracked diff against HEAD (including staged changes) to
   Deixic. For a specific patch use `git diff --cached | deixic guardrails check --stdin`.
   Review changes before sending them. Untracked files are outside the default diff, and
   the check names them.
   The repository name selects policy. It does not verify GitHub provenance.
4. Run `code-guardrails-mcp` from the same checkout for `guardrails_get_rules` and
   `guardrails_check_diff`. The bundled hooks provide rule context before edits and
   evaluate the tracked diff after edits. They do not submit prompt or tool inputs.
   Check **Activity** for decision IDs and matched rules. Ask Dex for the
   repository's recent Guardrails decisions using its workspace read.

Hosted checks cover recognized token patterns, direct Go SQL concatenation
with HTTP request values and unsafe Rust additions missing a preceding
`// SAFETY:` comment. These added-line checks accept UTF-8 Git patches up to
512 KiB. They do not run a full repository scan. A block, indeterminate result
or unavailable check makes `deixic guardrails check` exit unsuccessfully. Deixic records
the decision and input digest without storing the patch in policy history.

## Self-hosted Deixic Guardrails

Earlier releases were named Room and Code Guardrails. Former command names (`roomctl`, `roomd`,
`room-mcp`, `room-mcp-stdio`, `room-mcp-call`, `room-semgrep`) and `ROOM_*` settings
still work. A `CODE_GUARDRAILS_*` setting wins when both are set. MCP tools now
start with `guardrails_`, so update any tool allowlist. The Go module path, the
`room.v1` API, `room_` tokens, stored data and Semgrep rule metadata keep their
names so existing installations can upgrade in place.

For the standalone control plane set `CODE_GUARDRAILS_SERVER_URL=http://127.0.0.1:8787`
or your own HTTPS endpoint. Explicit local authentication and token settings
also keep clients on the standalone path. The daemon publishes
immutable, scoped rulesets; evaluates trusted analyzer receipts; governs typed
MCP identities; and records durable audit events.

```mermaid
flowchart LR
    Agent["Coding agent"] --> MCP["Deixic Guardrails MCP"]
    MCP --> API["Deixic Guardrails control plane"]
    API --> Analyzer["Trusted analyzer"]
    API --> DB[("SQLite audit and policy store")]
    Operator["Human operator"] --> Dashboard["Dashboard"]
    Dashboard --> API
```

### Standalone capabilities

- ConnectRPC and Protobuf admin/agent APIs.
- Four focused MCP tools: `guardrails_get_rules`, `guardrails_analyze_plan`, `guardrails_check_diff`, and `guardrails_open_policy_control`.
- Scoped opaque bearer credentials with separate admin and agent roles.
- A strict external-analyzer boundary: policy never classifies prompt, plan, diff, title, or display text.
- SQLite persistence for ruleset versions, MCP policy, and append-only audit events.
- A review-intelligence catalog that turns typed review claims and durable outcomes into replayed, staged policy candidates.
- Lifecycle hooks that fail closed unless `CODE_GUARDRAILS_HOOK_FAIL_OPEN=true` is explicitly set.

## Local setup

Create admin, reviewer, and repository-scoped agent credentials. Token plaintext
is written to private output files; the registry stores only SHA-256 digests.

```bash
go run ./cmd/code-guardrails token issue \
  --id local-admin --role admin --human-operator --output .code-guardrails/admin.token

go run ./cmd/code-guardrails token issue \
  --id review-automation --role reviewer --output .code-guardrails/reviewer.token

go run ./cmd/code-guardrails token issue \
  --id local-agent --role agent \
  --workspace local --repository haasonsaas/room --agent codex \
  --output .code-guardrails/agent.token
```

Start `code-guardrails-server`, then open `http://127.0.0.1:8787` and paste the admin token into
the in-memory token field. The dashboard does not persist tokens.

```bash
go run ./cmd/code-guardrails-server
```

Without an analyzer, evaluations return `INDETERMINATE`; enforcement callers
block that result. Local development can disable authentication on a loopback
listener with `CODE_GUARDRAILS_AUTH_MODE=disabled`.

### Semgrep analyzer

The Linux Semgrep adapter scans source snapshots with the OSS `semgrep-core`
1.139.0 binary. Bundled rules cover recognized secret string literals in Go
and Rust; selected Go SQL injection and outbound-destination flows; and selected
Rust flows involving request-derived panics, process arguments, filesystem
paths, non-cryptographic secret generation, and blocking locks before await.

```bash
go build -o ~/.local/bin/code-guardrails-semgrep ./cmd/code-guardrails-semgrep
```

See the [analyzer contract](docs/analyzer.md#semgrep-adapter) for the required
`semgrep-core`, repository, rule, coverage, and timeout configuration.

## Review intelligence

Deixic Guardrails records review claims and outcomes as typed evidence. Replays measure
candidate precision and recall before each rollout promotion.

```mermaid
flowchart LR
    Finding["Typed finding and outcomes"] --> Draft["Draft candidate"]
    Draft -->|"fresh replay"| Shadow
    Shadow -->|"precision and recall thresholds"| Warn
    Warn -->|"block thresholds and human approval"| Block
```

The `reviewer` credential can ingest evidence, infer candidates, run replays,
tune thresholds, and advance eligible non-protected policies. Block, pause, and
rollback require an authenticated human operator.

## MCP integration

Run the MCP sidecar separately:

```bash
CODE_GUARDRAILS_SERVER_URL=http://127.0.0.1:8787 \
CODE_GUARDRAILS_CONTROL_PLANE_URL=http://127.0.0.1:8787 \
go run ./cmd/code-guardrails-mcp-http
```

It listens at `http://127.0.0.1:8788/mcp` by default. MCP callers must send the
same scoped agent bearer credential; the sidecar validates and forwards each
request's credential, and binds MCP sessions to that principal. `code-guardrails-mcp-call`
reads `CODE_GUARDRAILS_TOKEN_FILE` for the caller.

Deixic Guardrails uses MCP elicitation only from typed evaluation state. A blocking
evaluation with required checks, evidence, remediation, or analyzer gaps can
offer a closed-choice form (`revise`, `run_required_checks`,
`provide_evidence`, or `open_control_plane`). Allow decisions and blocking
decisions without a typed next-step contract do not elicit. Accept, decline,
cancel, unsupported-client, and error outcomes are written to the append-only
audit log and bound to the original evaluation and authenticated agent scope.

`guardrails_open_policy_control` uses URL-mode elicitation for the human-only block,
pause, and rollback controls. Its inputs are a candidate ID, target rollout
stage, and the candidate's expected `updated_at` value. The sidecar creates the
URL only from `CODE_GUARDRAILS_CONTROL_PLANE_URL`, verifies candidate scope and freshness,
and audits both the offer and result. Opening the dashboard selects the
candidate and Rollout tab but never changes policy. The actual transition still
requires the dashboard's human-operator credential, confirmation, and
compare-and-swap checks. Do not put credentials in the control-plane URL.

### Codex

Keep general approvals locked down while allowing the user to review
MCP elicitations:

```toml
approval_policy = { granular = { sandbox_approval = false, rules = false, mcp_elicitations = true, request_permissions = false, skill_approval = false } }
approvals_reviewer = "user"
```

For reliable native Codex tool discovery, prefer the `code-guardrails-mcp` entrypoint
through a Codex plugin. It reads the agent token from a private
`CODE_GUARDRAILS_TOKEN_FILE`, so the Codex GUI process does not need to inherit a bearer
token environment variable. Because the stdio server is Codex's direct MCP
peer, guardrails form and URL elicitations render in the native Codex UI.

```bash
go build -o ~/.local/bin/code-guardrails-mcp ./cmd/code-guardrails-mcp
```

The plugin MCP entry should invoke that binary with `CODE_GUARDRAILS_TOKEN_FILE`,
`CODE_GUARDRAILS_SERVER_URL`, and `CODE_GUARDRAILS_CONTROL_PLANE_URL` in its non-secret environment.
After installing or updating the plugin, start a new Codex task so its MCP tool
catalog is rebuilt from the plugin.

## Hooks and CLI

```bash
CODE_GUARDRAILS_TOKEN_FILE=.code-guardrails/agent.token go run ./cmd/code-guardrails rules
CODE_GUARDRAILS_TOKEN_FILE=.code-guardrails/agent.token go run ./cmd/code-guardrails hook pre-tool < hook.json
CODE_GUARDRAILS_TOKEN_FILE=.code-guardrails/admin.token go run ./cmd/code-guardrails publish
```

The ruleset cache is a private, scoped advisory cache. Evaluations are performed
by the server and do not fall back to legacy local text heuristics when the server is
unavailable.

Credential registry changes are loaded live. Existing IDs cannot be reissued
through the bootstrap command; scope changes require the authenticated,
human-confirmed dashboard workflow, which rotates the token and records the
mutation receipt atomically without restarting `code-guardrails-server` or `code-guardrails-mcp-http`.

## Documentation

- [Architecture](docs/architecture.md)
- [Analyzer contract](docs/analyzer.md)
- [Rules](docs/rules.md)
- [Hooks](docs/hooks.md)

## Development

```bash
buf lint
buf generate
go test ./...
go test -race ./...
go vet ./...
```

## Deixic workspace

The self-hosted daemon and HTTP MCP sidecar can use Deixic Identity in place
of local bearer issuance. For each request the server checks Identity introspection,
then calls the Deixic Go SDK's GetClientSetup with the same bearer and exact
organization and workspace. The CLI and MCP rules read includes managed
guidance separately from executable rules. Guidance changes the scoped
view hash and never becomes an analyzer finding.

On the server, create a private file under `.code-guardrails` (mode 0600). Replace the
example IDs with Identity subjects and the workspace they belong to.

```json
{
  "organization_id": "example-org",
  "workspace_id": "example-workspace",
  "grants": [
    {"subject":"example-operator","role":"admin","human_operator":true},
    {"subject":"example-reviewer","role":"reviewer"},
    {"subject":"example-developer","role":"agent","repository":"example/project","agent_id":"codex"}
  ]
}
```

```bash
export CODE_GUARDRAILS_AUTH_MODE=deixic
export CODE_GUARDRAILS_CREDENTIAL_FILE=.code-guardrails/bindings.json
go run ./cmd/code-guardrails-server
# In a second shell with the same server configuration
go run ./cmd/code-guardrails-mcp-http
```

Use a current Deixic access token in the dashboard or point
`CODE_GUARDRAILS_TOKEN_FILE` at a private file containing it for `code-guardrails rules`, hooks
and MCP. Clients must trust the server host with that bearer. Use HTTPS for
remote connections. Replace expired tokens and restart long-running stdio
clients that read the file on startup.

Each subject has one guardrails role. All need console:read. Admin and reviewer
require a direct human session and console:write. Admin also needs a live
workspace admin or owner role. Agent tokens can only use an agent grant.
Delegation and service tokens are refused. Role edits take effect on the next
request or watch poll. Keep grants outside Git. An unreadable file, denied
workspace, unavailable platform or expired session fails closed.

Each server binds one workspace. The server appends a digest of the organization
and workspace to CODE_GUARDRAILS_DATA_FILE for a separate SQLite store. Switching
workspaces requires restarting the daemon and sidecar. Local rules and audit
history stay in their original store. Deixic owns membership and managed
guidance. A self-hosted installation owns its local policy, analyzer and audit data.
