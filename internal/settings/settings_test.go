package settings

import "testing"

func TestLookupPrefersCurrentNameAndFallsBackToRoom(t *testing.T) {
	const setting = "ENV_TEST_SETTING"
	if value, ok := Lookup(setting); ok || value != "" {
		t.Fatalf("unset = %q, %v", value, ok)
	}
	t.Setenv("ROOM_"+setting, "former")
	if value, ok := Lookup(setting); !ok || value != "former" {
		t.Fatalf("former name = %q, %v", value, ok)
	}
	t.Setenv("CODE_GUARDRAILS_"+setting, "current")
	if got := Get(setting); got != "current" {
		t.Fatalf("both names = %q, want the current one", got)
	}
	t.Setenv("CODE_GUARDRAILS_"+setting, "")
	if value, ok := Lookup(setting); !ok || value != "" {
		t.Fatalf("empty current name = %q, %v, want it to win", value, ok)
	}
}
