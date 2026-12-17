// Package settings reads Deixic Guardrails settings from the environment.
package settings

import "os"

const (
	prefix = "CODE_GUARDRAILS_"
	// The product shipped as Room. Self-hosted installations still set these.
	formerPrefix = "ROOM_"
)

// Lookup reads CODE_GUARDRAILS_<setting>, or ROOM_<setting> when the current
// name is not set at all. A current name set to an empty value still wins.
func Lookup(setting string) (string, bool) {
	if value, ok := os.LookupEnv(prefix + setting); ok {
		return value, true
	}
	return os.LookupEnv(formerPrefix + setting)
}

// Get returns the value of Lookup, or an empty string when neither name is set.
func Get(setting string) string {
	value, _ := Lookup(setting)
	return value
}
