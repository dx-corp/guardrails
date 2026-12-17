//go:build linux

package semgrep

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	roomv1 "github.com/haasonsaas/room/gen/go/room/v1"
	"github.com/haasonsaas/room/internal/catalog"
	"github.com/haasonsaas/room/internal/eval"
	"io"
	"regexp"
	"slices"
	"strings"
)

// This analyzer operates on additions in a unified diff only. It never resolves
// caller paths, starts an external tool, accepts client findings or loads a repo.
type hostedInput struct {
	Mode  string   `json:"mode"`
	Rules []string `json:"rules"`
	Diff  string   `json:"diff"`
}

var (
	secretLiteral = regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255}|sk-(?:proj-)?[A-Za-z0-9_-]{32,255}|xox[baprs]-[A-Za-z0-9-]{20,255})`)
	unsafeBlock   = regexp.MustCompile(`\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)`)
	// Inline SQL concatenation from an HTTP request. Passing a request value as
	// a bound argument does not meet this rule.
	requestSQL = regexp.MustCompile(`\.(?:Query|QueryRow|Exec)(?:Context)?\(\s*(?:\w+,\s*)?"[^"]*"\s*\+\s*\w+\.(?:FormValue|PostFormValue|PathValue|Header\.Get|URL\.Query\(\)\.Get)\(`)
)

func addedSignals(patch diffArtifact) map[roomv1.SignalKind]bool {
	found := make(map[roomv1.SignalKind]bool)
	for path, lines := range patch.added {
		for n := range lines {
			line := patch.expected[path][n]
			if secretLiteral.MatchString(line) {
				found[roomv1.SignalKind_SIGNAL_KIND_SECRET_LITERAL] = true
			}
			if strings.HasSuffix(path, ".go") && requestSQL.MatchString(line) {
				found[roomv1.SignalKind_SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT] = true
			}
			if strings.HasSuffix(path, ".rs") && unsafeBlock.MatchString(line) &&
				!strings.HasPrefix(strings.TrimSpace(line), "//") &&
				!strings.HasPrefix(strings.TrimSpace(patch.expected[path][n-1]), "// SAFETY:") {
				found[roomv1.SignalKind_SIGNAL_KIND_RUST_UNSAFE_WITHOUT_SAFETY_CONTRACT] = true
			}
		}
	}
	return found
}

func hostedCheck(in io.Reader, out io.Writer) error {
	dec := json.NewDecoder(io.LimitReader(in, 4<<20))
	dec.DisallowUnknownFields()
	var req hostedInput
	if err := dec.Decode(&req); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF || len(req.Diff) == 0 || len(req.Diff) > 512<<10 || len(req.Rules) == 0 {
		return errors.New("invalid hosted check input")
	}
	patch, err := parseDiff([]byte(req.Diff))
	if err != nil || strings.ContainsRune(req.Diff, 0) {
		return json.NewEncoder(out).Encode([]any{"indeterminate", []string{}})
	}
	stage, ok := map[string]roomv1.RolloutStage{"audit": roomv1.RolloutStage_ROLLOUT_STAGE_SHADOW, "warn": roomv1.RolloutStage_ROLLOUT_STAGE_WARN, "block": roomv1.RolloutStage_ROLLOUT_STAGE_BLOCK}[req.Mode]
	if !ok {
		return errors.New("invalid mode")
	}
	sum := sha256.Sum256([]byte(req.Diff))
	identity := &roomv1.AnalyzerIdentity{Id: "code-guardrails.added-lines", Version: "1"}
	receipt := &roomv1.AnalyzerReceipt{Analyzer: identity, InputSha256: sum[:], Status: roomv1.AnalysisStatus_ANALYSIS_STATUS_COMPLETE}
	rules := &roomv1.RulesetVersion{Id: "code-guardrails"}
	found := addedSignals(patch)
	for _, rule := range catalog.Rules() {
		if !slices.Contains(req.Rules, rule.GetId()) {
			continue
		}
		switch rule.GetId() {
		case "no-secret-literals", "sql-must-be-parameterized", "rust-unsafe-requires-safety-rationale":
		default:
			return errors.New("unsupported rule")
		}
		// Paths and hunk provenance have already been resolved by the detector,
		// including root-level and deeply nested Rust files.
		rule.Scope = nil
		rule.RolloutStage = stage
		rules.Rules = append(rules.Rules, rule)
		for _, kind := range rule.GetRequiredCoverage() {
			receipt.CoveredSignals = append(receipt.CoveredSignals, kind)
			if found[kind] {
				receipt.Signals = append(receipt.Signals, &roomv1.SecuritySignal{Kind: kind, Analyzer: identity, ConfidenceBasisPoints: 9500})
			}
		}
	}
	if len(rules.Rules) != len(req.Rules) {
		return errors.New("unknown or repeated rule")
	}
	report := &roomv1.AnalysisReport{Status: receipt.GetStatus(), Artifact: &roomv1.ArtifactRef{Phase: roomv1.AnalysisPhase_ANALYSIS_PHASE_DIFF, Sha256: sum[:], ChangedFiles: patch.paths()}, Receipts: []*roomv1.AnalyzerReceipt{receipt}}
	result := eval.NewPolicy([]*roomv1.AnalyzerIdentity{identity}, false).Evaluate(rules, &roomv1.EvaluationContext{}, report)
	verdict := "indeterminate"
	switch result.GetDecision() {
	case roomv1.Decision_DECISION_ALLOW:
		verdict = "allow"
	case roomv1.Decision_DECISION_WARN:
		verdict = "warn"
	case roomv1.Decision_DECISION_DENY, roomv1.Decision_DECISION_NEEDS_CHANGES:
		verdict = "block"
	}
	ids := make([]string, 0, len(result.GetMatches()))
	for _, match := range result.GetMatches() {
		ids = append(ids, match.GetRuleId())
	}
	return json.NewEncoder(out).Encode([]any{verdict, ids})
}
