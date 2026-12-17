//go:build !linux

// The snapshot boundary requires Linux openat2. Do not fall back to a
// path-based implementation on platforms without those resolution guarantees.
package semgrep

import "log"

func Main() {
	log.Fatal("code-guardrails-semgrep requires Linux with openat2")
}
