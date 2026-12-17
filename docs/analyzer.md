# Analyzer contract

The server launches one explicitly configured absolute executable without a shell.
The request is strict JSON on stdin and contains the analysis phase, base64 JSON
content bytes, changed files, working directory, and SHA-256 digests for the
input, the analyzer configuration, and—when `CODE_GUARDRAILS_ANALYZER_TOOL_FILE` is
set—the tool binary. The
executable must return exactly one JSON object on stdout; unknown or trailing
fields are rejected. The working directory is caller-supplied and must be
restricted by analyzers that read files.

The response declares the same phase and input digest, a status, complete
covered-signal names, and zero or more typed signals. It may also declare
`languages` and `frameworks` detected from the analyzed artifact. The server validates,
normalizes, deduplicates, and stamps those classifications onto the artifact;
policy uses them only when the report contains a valid receipt from the configured
analyzer. Agent-supplied classification cannot narrow a rule's scope. Every signal
has a stable fingerprint, a confidence from 0–10000, and optional typed
location/evidence hashes. The server—not the provider—stamps the configured analyzer
ID, version, configuration digest, and tool-binary digest onto accepted
receipts.

For `COMPLETE`, all signals configured for the analyzer must be present in
`covered_signals`, even when no finding exists. Process failure, digest mismatch,
unknown fields, incomplete coverage, undeclared signals, invalid locations, or
unconfigured signal names produce an explicit failed/invalid/unavailable report.
Policy then returns `INDETERMINATE` unless audit-only mode was deliberately set.

Configuration:

```bash
CODE_GUARDRAILS_ANALYZER_EXECUTABLE=/absolute/path/to/analyzer
CODE_GUARDRAILS_ANALYZER_ARGS='["--format","room-v1"]'
CODE_GUARDRAILS_ANALYZER_COVERED_SIGNALS='["SIGNAL_KIND_RUST_UNSAFE_WITHOUT_SAFETY_CONTRACT","SIGNAL_KIND_RUST_PANIC_IN_REQUEST_PATH"]'
CODE_GUARDRAILS_ANALYZER_CONFIG_FILE=/path/to/analyzer-config
CODE_GUARDRAILS_ANALYZER_TOOL_FILE=/path/to/scanner-binary   # optional; SHA-256 bound into receipts
CODE_GUARDRAILS_ANALYZER_ID=company.security-analyzer
CODE_GUARDRAILS_ANALYZER_VERSION=1
CODE_GUARDRAILS_ANALYZER_TIMEOUT=30s
```

`CODE_GUARDRAILS_WRITE_TIMEOUT` and every caller's `CODE_GUARDRAILS_CLIENT_TIMEOUT` must exceed the
analyzer timeout by more than five seconds. Defaults are 60 seconds for server
writes and 45 seconds for clients, leaving room for RPC and audit persistence
around the 30-second analyzer budget. `code-guardrails-mcp-http` also requires its write timeout
to exceed its upstream client timeout by more than five seconds.

Coverage is mandatory and uses exact `SignalKind` enum names. This prevents a
specialized analyzer from being treated as authoritative for checks it does not
implement. Rules that require signals outside the configured coverage evaluate
as indeterminate.

## Semgrep adapter

`cmd/code-guardrails-semgrep` runs Semgrep Community Edition against files named by a
unified diff. It requires three absolute paths:

- `--semgrep-core`: the `semgrep-core` executable included with Semgrep CE.
- `--config`: local rules file.
- `--repository-root`: the one repository eligible for scanning. It must match
  the request working directory after resolving symlinks.

The Linux adapter opens the repository once and uses `openat2` to confine target
reads beneath it. Target symlinks, special files, files larger than 64 MiB,
renames, binary patches, and malformed or incomplete unified diffs produce a
failed receipt. The adapter invokes `semgrep-core` with explicit snapshotted
targets, strict rule validation, disabled timeouts, and no ignore-file target
discovery. Any core parser error, target skip, or rule skip fails the receipt.
The scan runs in its own process group, so canceling the analysis kills
`semgrep-core` and anything it spawned.
Registry configuration URLs are not accepted.

Each policy-bearing Semgrep rule must provide these metadata fields:

```yaml
metadata:
  room_signal: SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT
  room_confidence_basis_points: 9000
```

Rules are authored as YAML fragments under `analyzers/semgrep/rules`, with one
rule per file. After editing a fragment, run `go generate ./analyzers/semgrep`
and commit the regenerated `analyzers/semgrep/room.yml`. That generated regular
file remains the production input passed to `cmd/code-guardrails-semgrep`; the server SHA-256
binds its exact bytes as `CODE_GUARDRAILS_ANALYZER_CONFIG_FILE`.

Pass every metadata signal through a repeated `--covered-signal` argument and
list the same signals in `CODE_GUARDRAILS_ANALYZER_COVERED_SIGNALS`. A finding that names an
undeclared signal or an invalid confidence produces a failed receipt. Findings
without `room_signal` metadata are ignored.

The bundled rules provide these coverage claims:

| Signal | Language | Detection |
| --- | --- | --- |
| `SIGNAL_KIND_SECRET_LITERAL` | Go, Rust | String literals matching GitHub, OpenAI, or Slack token formats |
| `SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT` | Go | Query, form, header, or path input reaching `database/sql` query text |
| `SIGNAL_KIND_UNTRUSTED_OUTBOUND_DESTINATION` | Go | Query, form, header, or path input reaching a package-level `net/http` request URL |
| `SIGNAL_KIND_RUST_PANIC_IN_REQUEST_PATH` | Rust | Hyper-style request URI or headers and Actix request values reaching `unwrap`, `expect`, or `panic` |
| `SIGNAL_KIND_RUST_COMMAND_WITH_UNTRUSTED_ARGUMENT` | Rust | Process environment/arguments and Hyper- or Actix-style request values reaching `Command::new`, `arg`, or `args` |
| `SIGNAL_KIND_RUST_WEAK_RNG_FOR_SECRET` | Rust | Secret-like assignments derived from `fastrand` module/`Rng`, `rand::rngs::SmallRng`, `oorandom::{Rand32,Rand64}`, or `nanorand::{WyRand,Pcg64}` |
| `SIGNAL_KIND_RUST_UNTRUSTED_PATH` | Rust | Process or request values reaching standard or Tokio filesystem reads, writes, metadata, creation, deletion, copy, or rename operations |
| `SIGNAL_KIND_RUST_BLOCKING_LOCK_ACROSS_AWAIT` | Rust | `lock`/`read`/`write` bindings using `unwrap` or `expect`, and `blocking_lock`/`blocking_read`/`blocking_write` bindings, followed by await without a matched explicit drop |

These rules model the listed source and sink families, not every framework API
or validation function. Semgrep CE tracks taint within a single file, so a
flow that crosses a file boundary produces no finding. The adapter uses
Semgrep's private core interface and is pinned and integration-tested against
`semgrep-core` 1.139.0. For taint
rules, a finding is retained when the added lines intersect either the reported
sink or a source/intermediate location in the core's dataflow trace.

Upgrading `semgrep-core` means: bump `semgrepCoreVersion` in
`internal/command/semgrep/main.go`, the `semgrep==` pin, and the `-version` assertion
in `.github/workflows/ci.yml`, then rerun the integration suite. A version
mismatch or a change to the core's private target-manifest or dataflow-trace
schema fails closed.

The bundled Semgrep rules do not claim
`SIGNAL_KIND_RUST_UNSAFE_WITHOUT_SAFETY_CONTRACT`,
`SIGNAL_KIND_RUST_PANIC_IN_LIBRARY_API`, or
`SIGNAL_KIND_RUST_UNVALIDATED_EXTERNAL_DESERIALIZATION`. The current rules do
not model safety-comment absence, public-library API boundaries, or validation
across definitions.

```bash
go build -o ~/.local/bin/code-guardrails-semgrep ./cmd/code-guardrails-semgrep

CODE_GUARDRAILS_ANALYZER_EXECUTABLE="$HOME/.local/bin/code-guardrails-semgrep"
CODE_GUARDRAILS_ANALYZER_ARGS='["--semgrep-core","/absolute/path/to/semgrep-core","--config","/absolute/path/to/code-guardrails/analyzers/semgrep/room.yml","--repository-root","/srv/repos/my-repository","--covered-signal","SIGNAL_KIND_SECRET_LITERAL","--covered-signal","SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT","--covered-signal","SIGNAL_KIND_UNTRUSTED_OUTBOUND_DESTINATION","--covered-signal","SIGNAL_KIND_RUST_PANIC_IN_REQUEST_PATH","--covered-signal","SIGNAL_KIND_RUST_COMMAND_WITH_UNTRUSTED_ARGUMENT","--covered-signal","SIGNAL_KIND_RUST_WEAK_RNG_FOR_SECRET","--covered-signal","SIGNAL_KIND_RUST_UNTRUSTED_PATH","--covered-signal","SIGNAL_KIND_RUST_BLOCKING_LOCK_ACROSS_AWAIT"]'
CODE_GUARDRAILS_ANALYZER_CONFIG_FILE=/absolute/path/to/code-guardrails/analyzers/semgrep/room.yml
CODE_GUARDRAILS_ANALYZER_TOOL_FILE=/absolute/path/to/semgrep-core
CODE_GUARDRAILS_ANALYZER_COVERED_SIGNALS='["SIGNAL_KIND_SECRET_LITERAL","SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT","SIGNAL_KIND_UNTRUSTED_OUTBOUND_DESTINATION","SIGNAL_KIND_RUST_PANIC_IN_REQUEST_PATH","SIGNAL_KIND_RUST_COMMAND_WITH_UNTRUSTED_ARGUMENT","SIGNAL_KIND_RUST_WEAK_RNG_FOR_SECRET","SIGNAL_KIND_RUST_UNTRUSTED_PATH","SIGNAL_KIND_RUST_BLOCKING_LOCK_ACROSS_AWAIT"]'
CODE_GUARDRAILS_ANALYZER_ID=room.semgrep
CODE_GUARDRAILS_ANALYZER_VERSION=1
```

`CODE_GUARDRAILS_ANALYZER_CONFIG_FILE` binds the rules file contents to the analyzer
identity, and `CODE_GUARDRAILS_ANALYZER_TOOL_FILE` binds the `semgrep-core` binary the
same way. The setting is optional in the analyzer contract, but the stock
`code-guardrails-semgrep` adapter requires it: without a digest, every diff request fails
with `tool_digest_mismatch`. The adapter resolves the tool path at
startup—pipx-style symlinked installs work—hashes the resolved binary once,
and re-resolves it on every diff request; a binary that changed since startup
also fails with `tool_digest_mismatch`. Restart the adapter after upgrading
`semgrep-core`.
The adapter returns `PARTIAL` for plan analysis and does not claim signal
coverage for plans.
