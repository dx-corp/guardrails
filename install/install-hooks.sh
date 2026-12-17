#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
CODE_GUARDRAILS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

mkdir -p "$ROOT/.codex" "$ROOT/.claude"
cp "$CODE_GUARDRAILS_ROOT/hooks/codex/hooks.json" "$ROOT/.codex/hooks.json"
cp "$CODE_GUARDRAILS_ROOT/hooks/claude/settings.json" "$ROOT/.claude/settings.json"

echo "Installed Deixic Guardrails hook templates into:"
echo "  $ROOT/.codex/hooks.json"
echo "  $ROOT/.claude/settings.json"
echo
echo "Install code-guardrails if needed:"
printf '  cd %q && go install ./cmd/code-guardrails\n' "$CODE_GUARDRAILS_ROOT"
