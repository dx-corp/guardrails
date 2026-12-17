package store

import (
	roomv1 "github.com/haasonsaas/room/gen/go/room/v1"
	"github.com/haasonsaas/room/internal/catalog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func defaultRules() []*roomv1.Rule { return catalog.Rules() }

var legacySignals = map[string]roomv1.SignalKind{
	"touches_tenant_data_without_scope":                     roomv1.SignalKind_SIGNAL_KIND_TENANT_ACCESS_WITHOUT_TRUSTED_SCOPE,
	"protected_handler_without_auth_context":                roomv1.SignalKind_SIGNAL_KIND_PROTECTED_ACCESS_WITHOUT_AUTH_CONTEXT,
	"secret_literal":                                        roomv1.SignalKind_SIGNAL_KIND_SECRET_LITERAL,
	"unsafe_sql_construction":                               roomv1.SignalKind_SIGNAL_KIND_DYNAMIC_SQL_WITH_UNTRUSTED_INPUT,
	"external_fetch_without_allowlist":                      roomv1.SignalKind_SIGNAL_KIND_UNTRUSTED_OUTBOUND_DESTINATION,
	"privilege_change_without_audit":                        roomv1.SignalKind_SIGNAL_KIND_PRIVILEGE_MUTATION_WITHOUT_AUDIT,
	"webhook_without_signature_verification":                roomv1.SignalKind_SIGNAL_KIND_UNSIGNED_WEBHOOK,
	"password_storage_without_hashing":                      roomv1.SignalKind_SIGNAL_KIND_PASSWORD_PERSISTENCE_WITHOUT_KDF,
	"public_sensitive_endpoint_without_rate_limit":          roomv1.SignalKind_SIGNAL_KIND_PUBLIC_CREDENTIAL_FLOW_WITHOUT_RATE_LIMIT,
	"destructive_shell":                                     roomv1.SignalKind_SIGNAL_KIND_DESTRUCTIVE_OPERATION,
	"rust_unsafe_without_safety_rationale":                  roomv1.SignalKind_SIGNAL_KIND_RUST_UNSAFE_WITHOUT_SAFETY_CONTRACT,
	"rust_unwrap_or_expect_in_request_path":                 roomv1.SignalKind_SIGNAL_KIND_RUST_PANIC_IN_REQUEST_PATH,
	"rust_command_with_user_input":                          roomv1.SignalKind_SIGNAL_KIND_RUST_COMMAND_WITH_UNTRUSTED_ARGUMENT,
	"rust_weak_rng_for_secret":                              roomv1.SignalKind_SIGNAL_KIND_RUST_WEAK_RNG_FOR_SECRET,
	"rust_path_traversal_without_canonicalize":              roomv1.SignalKind_SIGNAL_KIND_RUST_UNTRUSTED_PATH,
	"rust_panic_in_library_or_api":                          roomv1.SignalKind_SIGNAL_KIND_RUST_PANIC_IN_LIBRARY_API,
	"rust_std_mutex_across_await":                           roomv1.SignalKind_SIGNAL_KIND_RUST_BLOCKING_LOCK_ACROSS_AWAIT,
	"rust_serde_external_input_missing_deny_unknown_fields": roomv1.SignalKind_SIGNAL_KIND_RUST_UNVALIDATED_EXTERNAL_DESERIALIZATION,
}

func migrateKnownRules(rules []*roomv1.Rule) bool {
	migrated := false
	for _, rule := range rules {
		migrated = migrateKnownRule(rule) || migrated
	}
	return migrated
}

func migrateKnownRule(rule *roomv1.Rule) bool {
	if rule == nil || len(rule.GetTriggers()) > 0 || len(rule.GetChecks()) != 1 {
		return false
	}
	check := rule.GetChecks()[0]
	signal, ok := legacySignal(check)
	if !ok {
		return false
	}
	rule.Triggers = []*roomv1.SignalSelector{{Signal: signal, Phases: []roomv1.AnalysisPhase{roomv1.AnalysisPhase_ANALYSIS_PHASE_PLAN, roomv1.AnalysisPhase_ANALYSIS_PHASE_DIFF}, MinimumConfidenceBasisPoints: 8000}}
	rule.RequiredCoverage = []roomv1.SignalKind{signal}
	rule.Checks = nil
	rule.UpdatedAt = timestamppb.Now()
	return true
}

func legacySignal(check *roomv1.RuleCheck) (roomv1.SignalKind, bool) {
	if check == nil {
		return roomv1.SignalKind_SIGNAL_KIND_UNSPECIFIED, false
	}
	if check.GetKind() == roomv1.CheckKind_CHECK_KIND_PLAN_TEXT && check.GetExpression() == "missing_any:auth,session,principal,claims" {
		return roomv1.SignalKind_SIGNAL_KIND_PROTECTED_ACCESS_WITHOUT_AUTH_CONTEXT, true
	}
	if check.GetKind() != roomv1.CheckKind_CHECK_KIND_HEURISTIC {
		return roomv1.SignalKind_SIGNAL_KIND_UNSPECIFIED, false
	}
	signal, ok := legacySignals[check.GetExpression()]
	return signal, ok
}
